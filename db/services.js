/**
 * db/services.js — Unified Data Access Layer for SENTIQ
 * Parameterized queries, transaction safety, and referential integrity
 */

'use strict';

const crypto = require('crypto');
const { getDatabase } = require('./database');
const alertManager = require('../engine/alertManager');
const correlationEngine = require('../engine/correlationEngine');
const { ThreatEnricher } = require('../engine/threatEnricher');
const { StixEngine } = require('../engine/stixParser');
const { MitreAttackEngine } = require('../engine/mitreAttack');
const { VulnerabilityManager } = require('../engine/vulnManager');
const { RiskEngine } = require('../engine/riskEngine');
const { RelationshipEngine } = require('../engine/relationshipEngine');
const { DecisionEngine } = require('../engine/decisionEngine');
const { ResponseLibrary } = require('../engine/responseLibrary');
const { SoarExecutionEngine } = require('../engine/soarExecutionEngine');
const { VerificationEngine } = require('../engine/verificationEngine');
const { PlaybookEngine } = require('../engine/playbookEngine');
const { RemediationManager } = require('../engine/remediationManager');
const { ThreatAnticipationEngine } = require('../engine/threatAnticipationEngine');
const { HistoricalAnalyticsEngine } = require('../engine/historicalAnalyticsEngine');
const { AttackPathEngine } = require('../engine/attackPathEngine');
const { PredictiveAnalyticsEngine } = require('../engine/predictiveAnalyticsEngine');
const { ContinuousLearningEngine } = require('../engine/continuousLearningEngine');
const { ProactiveRecommendationEngine } = require('../engine/proactiveRecommendationEngine');
const { DataQualityEngine } = require('../engine/dataQualityEngine');
const { LifecycleOrchestrator } = require('../engine/lifecycleOrchestrator');
const { DecisionOrchestrationEngine } = require('../engine/decisionOrchestrationEngine');
const { UnifiedDashboardEngine } = require('../engine/unifiedDashboardEngine');
const { ScenarioWorkflowRunner } = require('../engine/scenarioWorkflowRunner');
const { DataConsistencyEngine } = require('../engine/dataConsistencyEngine');
const { PerformanceOptimizationEngine } = require('../engine/performanceOptimizationEngine');
const { SystemHealthManager } = require('../engine/systemHealthManager');
const { ReportingEngine } = require('../engine/reportingEngine');

// ── Dashboard Service ──
const dashboardService = {
  getSummary() {
    const db = getDatabase();
    const eventsCount = db.prepare('SELECT COUNT(*) AS count FROM security_events').get().count;
    const threatsCount = db.prepare('SELECT COUNT(*) AS count FROM threat_indicators').get().count;
    const alertsCount = db.prepare('SELECT COUNT(*) AS count FROM detection_alerts').get().count;
    const openIncidents = db.prepare("SELECT COUNT(*) AS count FROM incidents WHERE status IN ('open', 'investigating')").get().count;
    const criticalIncidents = db.prepare("SELECT COUNT(*) AS count FROM incidents WHERE severity = 'critical'").get().count;
    const resolvedIncidents = db.prepare("SELECT COUNT(*) AS count FROM incidents WHERE status IN ('resolved', 'closed', 'contained')").get().count;
    const assetsCount = db.prepare('SELECT COUNT(*) AS count FROM assets').get().count;
    const highRiskAssets = db.prepare("SELECT COUNT(*) AS count FROM assets WHERE status IN ('warning', 'critical') OR criticality = 'critical'").get().count;
    const activeSoarBlocks = db.prepare("SELECT COUNT(*) AS count FROM response_actions WHERE status = 'contained'").get().count;

    return {
      totalEvents: eventsCount,
      totalThreats: threatsCount,
      detectionAlerts: alertsCount,
      openIncidents: openIncidents,
      criticalIncidents: criticalIncidents,
      resolvedIncidents: resolvedIncidents,
      totalAssets: assetsCount,
      highRiskAssets: highRiskAssets,
      activeSoarBlocks: activeSoarBlocks,
      timestamp: new Date().toISOString()
    };
  },

  getThreatStatistics() {
    const db = getDatabase();
    const severityRows = db.prepare(`
      SELECT severity, COUNT(*) AS count
      FROM threat_indicators
      GROUP BY severity
    `).all();

    const typeRows = db.prepare(`
      SELECT indicator_type, COUNT(*) AS count
      FROM threat_indicators
      GROUP BY indicator_type
    `).all();

    const severityMap = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const r of severityRows) {
      if (severityMap[r.severity.toLowerCase()] !== undefined) {
        severityMap[r.severity.toLowerCase()] = r.count;
      }
    }

    const typeMap = {};
    for (const r of typeRows) {
      typeMap[r.indicator_type] = r.count;
    }

    return {
      bySeverity: severityMap,
      byType: typeMap,
      total: db.prepare('SELECT COUNT(*) AS count FROM threat_indicators').get().count
    };
  },

  getIncidentStatistics() {
    const db = getDatabase();
    const statusRows = db.prepare(`
      SELECT status, COUNT(*) AS count
      FROM incidents
      GROUP BY status
    `).all();

    const severityRows = db.prepare(`
      SELECT severity, COUNT(*) AS count
      FROM incidents
      GROUP BY severity
    `).all();

    const categoryRows = db.prepare(`
      SELECT category, COUNT(*) AS count
      FROM incidents
      GROUP BY category
    `).all();

    const statusMap = { open: 0, investigating: 0, contained: 0, resolved: 0, closed: 0 };
    for (const r of statusRows) {
      if (statusMap[r.status.toLowerCase()] !== undefined) {
        statusMap[r.status.toLowerCase()] = r.count;
      }
    }

    const severityMap = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const r of severityRows) {
      if (severityMap[r.severity.toLowerCase()] !== undefined) {
        severityMap[r.severity.toLowerCase()] = r.count;
      }
    }

    const categories = {};
    for (const r of categoryRows) {
      categories[r.category] = r.count;
    }

    return {
      byStatus: statusMap,
      bySeverity: severityMap,
      byCategory: categories,
      total: db.prepare('SELECT COUNT(*) AS count FROM incidents').get().count
    };
  },

  getAssetRisk() {
    const db = getDatabase();
    const assets = db.prepare('SELECT * FROM assets').all();
    const incidents = db.prepare('SELECT id, severity, status, target_host FROM incidents').all();

    return assets.map(a => {
      let riskScore = 15;
      if (a.criticality === 'critical') riskScore += 35;
      else if (a.criticality === 'high') riskScore += 25;
      else if (a.criticality === 'medium') riskScore += 15;

      if (a.status === 'warning') riskScore += 20;
      if (a.status === 'critical') riskScore += 40;

      // Check linked incidents
      const linked = incidents.filter(i => (i.target_host && i.target_host.toLowerCase().includes(a.name.toLowerCase().split(' ')[0])));
      for (const inc of linked) {
        if (inc.status === 'open') {
          if (inc.severity === 'critical') riskScore += 30;
          else if (inc.severity === 'high') riskScore += 20;
          else riskScore += 10;
        } else if (inc.status === 'contained') {
          riskScore += 5;
        }
      }

      return {
        ...a,
        riskScore: Math.min(riskScore, 100),
        linkedIncidentsCount: linked.length
      };
    }).sort((a, b) => b.riskScore - a.riskScore);
  },

  getRecentActivity(limit = 10) {
    const db = getDatabase();
    const recentIncidents = db.prepare(`
      SELECT id, title, severity, status, created_at AS timestamp, 'incident' AS activity_type
      FROM incidents
      ORDER BY created_at DESC
      LIMIT ?
    `).all(limit);

    const recentActions = db.prepare(`
      SELECT id, action_type AS title, 'high' AS severity, status, created_at AS timestamp, 'soar' AS activity_type
      FROM response_actions
      ORDER BY created_at DESC
      LIMIT ?
    `).all(limit);

    const recentAudit = db.prepare(`
      SELECT id, action AS title, severity, 'completed' AS status, created_at AS timestamp, 'audit' AS activity_type
      FROM audit_logs
      ORDER BY created_at DESC
      LIMIT ?
    `).all(limit);

    return [...recentIncidents, ...recentActions, ...recentAudit]
      .sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp))
      .slice(0, limit);
  }
};

// ── Threat Intelligence Service ──
const threatService = {
  listThreats(filters = {}) {
    const db = getDatabase();
    let query = 'SELECT * FROM threat_indicators WHERE 1=1';
    const params = [];

    if (filters.search) {
      query += ' AND (indicator_value LIKE ? OR actor LIKE ? OR cve LIKE ? OR threat_type LIKE ?)';
      const s = `%${filters.search}%`;
      params.push(s, s, s, s);
    }
    if (filters.severity) {
      query += ' AND LOWER(severity) = LOWER(?)';
      params.push(filters.severity);
    }
    if (filters.type) {
      query += ' AND LOWER(indicator_type) = LOWER(?)';
      params.push(filters.type);
    }
    if (filters.status) {
      query += ' AND LOWER(status) = LOWER(?)';
      params.push(filters.status);
    }

    query += ' ORDER BY created_at DESC';

    if (filters.limit) {
      query += ' LIMIT ?';
      params.push(parseInt(filters.limit, 10));
      if (filters.offset) {
        query += ' OFFSET ?';
        params.push(parseInt(filters.offset, 10));
      }
    }

    const threats = db.prepare(query).all(...params);
    const total = db.prepare('SELECT COUNT(*) AS count FROM threat_indicators').get().count;

    return { total, threats };
  },

  getThreat(id) {
    const db = getDatabase();
    return db.prepare('SELECT * FROM threat_indicators WHERE id = ?').get(id) || null;
  },

  createThreat(data) {
    const db = getDatabase();
    const id = data.id || 'ti-' + crypto.randomUUID().slice(0, 8);
    const now = new Date().toISOString();

    const insert = db.prepare(`
      INSERT INTO threat_indicators (
        id, indicator_value, indicator_type, threat_type, category, severity,
        confidence, actor, cve, origin_country, protocol, port, status, description, source_id, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    insert.run(
      id,
      data.indicator_value || data.ioc || data.value,
      data.indicator_type || data.iocType || data.type || 'IP',
      data.threat_type || data.type || 'Malicious Activity',
      data.category || 'General Threat',
      data.severity || 'medium',
      parseInt(data.confidence || 85, 10),
      data.actor || 'Unknown Actor',
      data.cve || 'N/A',
      data.origin_country || data.origin || 'Unknown',
      data.protocol || 'TCP',
      data.port ? parseInt(data.port, 10) : null,
      data.status || 'Active',
      data.description || '',
      data.source_id || 'src-internal',
      now,
      now
    );

    return this.getThreat(id);
  },

  updateThreat(id, data) {
    const db = getDatabase();
    const existing = this.getThreat(id);
    if (!existing) return null;

    const now = new Date().toISOString();
    const update = db.prepare(`
      UPDATE threat_indicators SET
        indicator_value = ?, indicator_type = ?, threat_type = ?, category = ?,
        severity = ?, confidence = ?, actor = ?, cve = ?, origin_country = ?,
        protocol = ?, port = ?, status = ?, description = ?, updated_at = ?
      WHERE id = ?
    `);

    update.run(
      data.indicator_value || data.ioc || data.value || existing.indicator_value,
      data.indicator_type || data.iocType || data.type || existing.indicator_type,
      data.threat_type || existing.threat_type,
      data.category || existing.category,
      data.severity || existing.severity,
      parseInt(data.confidence || existing.confidence, 10),
      data.actor || existing.actor,
      data.cve || existing.cve,
      data.origin_country || data.origin || existing.origin_country,
      data.protocol || existing.protocol,
      data.port !== undefined ? parseInt(data.port, 10) : existing.port,
      data.status || existing.status,
      data.description !== undefined ? data.description : existing.description,
      now,
      id
    );

    return this.getThreat(id);
  },

  deleteThreat(id) {
    const db = getDatabase();
    const existing = this.getThreat(id);
    if (!existing) return false;

    db.prepare('DELETE FROM threat_indicators WHERE id = ?').run(id);
    return true;
  }
};

// ── Incidents Service ──
const incidentService = {
  listIncidents(filters = {}) {
    const db = getDatabase();
    let query = 'SELECT * FROM incidents WHERE 1=1';
    const params = [];

    if (filters.search) {
      query += ' AND (title LIKE ? OR description LIKE ? OR source_ip LIKE ? OR target_host LIKE ?)';
      const s = `%${filters.search}%`;
      params.push(s, s, s, s);
    }
    if (filters.status) {
      query += ' AND LOWER(status) = LOWER(?)';
      params.push(filters.status);
    }
    if (filters.severity) {
      query += ' AND LOWER(severity) = LOWER(?)';
      params.push(filters.severity);
    }

    query += ' ORDER BY created_at DESC';

    const incidents = db.prepare(query).all(...params);
    const total = db.prepare('SELECT COUNT(*) AS count FROM incidents').get().count;

    return { total, incidents };
  },

  getIncident(id) {
    const db = getDatabase();
    const inc = db.prepare('SELECT * FROM incidents WHERE id = ?').get(id);
    if (!inc) return null;

    const timeline = db.prepare('SELECT * FROM incident_timeline WHERE incident_id = ? ORDER BY created_at ASC').all(id);
    const comments = db.prepare('SELECT * FROM incident_comments WHERE incident_id = ? ORDER BY created_at ASC').all(id);
    const assets = db.prepare(`
      SELECT a.*, ia.relationship_type
      FROM incident_assets ia
      JOIN assets a ON ia.asset_id = a.id
      WHERE ia.incident_id = ?
    `).all(id);
    const indicators = db.prepare(`
      SELECT ti.*
      FROM incident_indicators ii
      JOIN threat_indicators ti ON ii.indicator_id = ti.id
      WHERE ii.incident_id = ?
    `).all(id);

    return {
      ...inc,
      timeline,
      comments,
      assets,
      indicators
    };
  },

  createIncident(data, actor = 'System') {
    const db = getDatabase();
    const id = data.id || 'inc-' + crypto.randomUUID().slice(0, 8);
    const now = new Date().toISOString();

    const insert = db.prepare(`
      INSERT INTO incidents (
        id, title, category, severity, status, assignee, description,
        mitre_tactic, source_ip, target_host, attack_chain_id, created_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    insert.run(
      id,
      data.title,
      data.category || 'General Incident',
      data.severity || 'medium',
      data.status || 'open',
      data.assignee || 'Unassigned',
      data.description || '',
      data.mitre_tactic || data.mitreTactic || 'General Attack Tactic',
      data.source_ip || data.sourceIp || null,
      data.target_host || data.targetHost || null,
      data.attack_chain_id || data.attackChainId || null,
      actor,
      now,
      now
    );

    // Initial timeline record
    const insertTl = db.prepare(`
      INSERT INTO incident_timeline (id, incident_id, event_type, description, actor, created_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `);
    insertTl.run(`tl-${id}-01`, id, 'created', `Incident created with severity [${data.severity || 'medium'}].`, actor, now);

    // Link asset if specified
    if (data.asset_id || data.assetId) {
      db.prepare('INSERT OR IGNORE INTO incident_assets (incident_id, asset_id, relationship_type) VALUES (?, ?, ?)').run(id, data.asset_id || data.assetId, 'target');
    }

    return this.getIncident(id);
  },

  updateIncident(id, data, actor = 'System') {
    const db = getDatabase();
    const existing = db.prepare('SELECT * FROM incidents WHERE id = ?').get(id);
    if (!existing) return null;

    const now = new Date().toISOString();
    const newStatus = data.status || existing.status;
    const newSeverity = data.severity || existing.severity;
    const newAssignee = data.assignee || existing.assignee;

    const update = db.prepare(`
      UPDATE incidents SET
        title = ?, category = ?, severity = ?, status = ?, assignee = ?,
        description = ?, mitre_tactic = ?, source_ip = ?, target_host = ?, updated_at = ?
      WHERE id = ?
    `);

    update.run(
      data.title || existing.title,
      data.category || existing.category,
      newSeverity,
      newStatus,
      newAssignee,
      data.description !== undefined ? data.description : existing.description,
      data.mitre_tactic || data.mitreTactic || existing.mitre_tactic,
      data.source_ip || data.sourceIp || existing.source_ip,
      data.target_host || data.targetHost || existing.target_host,
      now,
      id
    );

    // Log timeline on status change
    if (newStatus !== existing.status) {
      db.prepare(`
        INSERT INTO incident_timeline (id, incident_id, event_type, description, actor, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
      `).run(`tl-${crypto.randomUUID().slice(0, 8)}`, id, 'status_change', `Status transitioned from [${existing.status}] to [${newStatus}].`, actor, now);
    }

    // Log timeline on assignment change
    if (newAssignee !== existing.assignee) {
      db.prepare(`
        INSERT INTO incident_timeline (id, incident_id, event_type, description, actor, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
      `).run(`tl-${crypto.randomUUID().slice(0, 8)}`, id, 'assigned', `Assigned to analyst [${newAssignee}].`, actor, now);
    }

    return this.getIncident(id);
  },

  deleteIncident(id) {
    const db = getDatabase();
    const existing = db.prepare('SELECT id FROM incidents WHERE id = ?').get(id);
    if (!existing) return false;

    db.prepare('DELETE FROM incidents WHERE id = ?').run(id);
    return true;
  },

  assignIncident(id, assignee, actor = 'System') {
    return this.updateIncident(id, { assignee }, actor);
  },

  addComment(incidentId, { userId, authorName, comment }) {
    const db = getDatabase();
    const id = 'cmt-' + crypto.randomUUID().slice(0, 8);
    const now = new Date().toISOString();

    db.prepare(`
      INSERT INTO incident_comments (id, incident_id, user_id, author_name, comment, created_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(id, incidentId, userId || null, authorName || 'Analyst', comment, now);

    db.prepare(`
      INSERT INTO incident_timeline (id, incident_id, event_type, description, actor, created_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(`tl-${id}`, incidentId, 'comment_added', `Analyst note added by ${authorName}.`, authorName, now);

    return db.prepare('SELECT * FROM incident_comments WHERE id = ?').get(id);
  },

  getTimeline(incidentId) {
    const db = getDatabase();
    return db.prepare('SELECT * FROM incident_timeline WHERE incident_id = ? ORDER BY created_at ASC').all(incidentId);
  }
};

// ── Asset Service ──
const assetService = {
  listAssets() {
    const db = getDatabase();
    return db.prepare('SELECT * FROM assets ORDER BY created_at DESC').all();
  },

  getAsset(id) {
    const db = getDatabase();
    const asset = db.prepare('SELECT * FROM assets WHERE id = ?').get(id);
    if (!asset) return null;

    const linkedIncidents = db.prepare(`
      SELECT i.*, ia.relationship_type
      FROM incident_assets ia
      JOIN incidents i ON ia.incident_id = i.id
      WHERE ia.asset_id = ?
    `).all(id);

    return { ...asset, linkedIncidents };
  },

  createAsset(data) {
    const db = getDatabase();
    const id = data.id || 'asset-' + crypto.randomUUID().slice(0, 8);
    const now = new Date().toISOString();

    db.prepare(`
      INSERT INTO assets (
        id, name, ip, type, status, criticality, owner, location, notes,
        url, environment, last_status_code, last_latency_ms, last_checked_at,
        security_score, security_issues, monitoring_enabled, created_at, updated_at
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      id,
      data.name,
      data.ip || null,
      data.type || 'web-app',
      data.status || 'online',
      data.criticality || 'medium',
      data.owner || null,
      data.location || null,
      data.notes || null,
      data.url || null,
      data.environment || 'Production',
      data.last_status_code !== undefined ? data.last_status_code : null,
      data.last_latency_ms !== undefined ? data.last_latency_ms : null,
      data.last_checked_at || null,
      data.security_score !== undefined ? data.security_score : 100,
      typeof data.security_issues === 'object' ? JSON.stringify(data.security_issues) : (data.security_issues || '[]'),
      data.monitoring_enabled !== undefined ? (data.monitoring_enabled ? 1 : 0) : 1,
      now,
      now
    );

    return this.getAsset(id);
  },

  updateAsset(id, data) {
    const db = getDatabase();
    const existing = db.prepare('SELECT * FROM assets WHERE id = ?').get(id);
    if (!existing) return null;

    const now = new Date().toISOString();
    db.prepare(`
      UPDATE assets SET
        name = ?, ip = ?, type = ?, status = ?, criticality = ?,
        owner = ?, location = ?, notes = ?, url = ?, environment = ?,
        last_status_code = ?, last_latency_ms = ?, last_checked_at = ?,
        security_score = ?, security_issues = ?, monitoring_enabled = ?, updated_at = ?
      WHERE id = ?
    `).run(
      data.name || existing.name,
      data.ip !== undefined ? data.ip : existing.ip,
      data.type || existing.type,
      data.status || existing.status,
      data.criticality || existing.criticality,
      data.owner !== undefined ? data.owner : existing.owner,
      data.location !== undefined ? data.location : existing.location,
      data.notes !== undefined ? data.notes : existing.notes,
      data.url !== undefined ? data.url : existing.url,
      data.environment !== undefined ? data.environment : existing.environment,
      data.last_status_code !== undefined ? data.last_status_code : existing.last_status_code,
      data.last_latency_ms !== undefined ? data.last_latency_ms : existing.last_latency_ms,
      data.last_checked_at !== undefined ? data.last_checked_at : existing.last_checked_at,
      data.security_score !== undefined ? data.security_score : existing.security_score,
      typeof data.security_issues === 'object' ? JSON.stringify(data.security_issues) : (data.security_issues !== undefined ? data.security_issues : existing.security_issues),
      data.monitoring_enabled !== undefined ? (data.monitoring_enabled ? 1 : 0) : existing.monitoring_enabled,
      now,
      id
    );

    return this.getAsset(id);
  },

  deleteAsset(id) {
    const db = getDatabase();
    const existing = db.prepare('SELECT id FROM assets WHERE id = ?').get(id);
    if (!existing) return false;

    db.prepare('DELETE FROM assets WHERE id = ?').run(id);
    return true;
  }
};

// ── Detection Rules Service ──
const ruleService = {
  listRules() {
    const db = getDatabase();
    return db.prepare('SELECT * FROM detection_rules ORDER BY created_at DESC').all();
  },

  getRule(id) {
    const db = getDatabase();
    return db.prepare('SELECT * FROM detection_rules WHERE id = ?').get(id) || null;
  },

  createRule(data, userId = null) {
    const db = getDatabase();
    const id = data.id || 'rule-' + crypto.randomUUID().slice(0, 8);
    const now = new Date().toISOString();

    db.prepare(`
      INSERT INTO detection_rules (
        id, name, description, category, severity, event_source, condition,
        threshold, time_window_sec, group_by, status,
        mitre_technique, mitre_technique_id, mitre_technique_name, mitre_tactic,
        created_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      id,
      data.name,
      data.description || null,
      data.category || 'Threat Detection',
      data.severity || 'medium',
      data.event_source || 'all',
      typeof data.condition === 'object' ? JSON.stringify(data.condition) : (data.condition || '{}'),
      data.threshold !== undefined ? parseInt(data.threshold, 10) : 1,
      data.time_window_sec !== undefined ? parseInt(data.time_window_sec, 10) : 60,
      data.group_by || null,
      data.status || 'active',
      data.mitre_technique || data.mitreTechnique || null,
      data.mitre_technique_id || null,
      data.mitre_technique_name || null,
      data.mitre_tactic || null,
      userId,
      now,
      now
    );

    return this.getRule(id);
  },

  updateRule(id, data) {
    const db = getDatabase();
    const existing = this.getRule(id);
    if (!existing) return null;

    const now = new Date().toISOString();
    db.prepare(`
      UPDATE detection_rules SET
        name = ?, description = ?, category = ?, severity = ?, event_source = ?,
        condition = ?, threshold = ?, time_window_sec = ?, group_by = ?, status = ?,
        mitre_technique = ?, mitre_technique_id = ?, mitre_technique_name = ?, mitre_tactic = ?,
        updated_at = ?
      WHERE id = ?
    `).run(
      data.name || existing.name,
      data.description !== undefined ? data.description : existing.description,
      data.category || existing.category,
      data.severity || existing.severity,
      data.event_source || existing.event_source,
      data.condition !== undefined ? (typeof data.condition === 'object' ? JSON.stringify(data.condition) : data.condition) : existing.condition,
      data.threshold !== undefined ? parseInt(data.threshold, 10) : existing.threshold,
      data.time_window_sec !== undefined ? parseInt(data.time_window_sec, 10) : existing.time_window_sec,
      data.group_by !== undefined ? data.group_by : existing.group_by,
      data.status || existing.status,
      data.mitre_technique !== undefined ? data.mitre_technique : existing.mitre_technique,
      data.mitre_technique_id !== undefined ? data.mitre_technique_id : existing.mitre_technique_id,
      data.mitre_technique_name !== undefined ? data.mitre_technique_name : existing.mitre_technique_name,
      data.mitre_tactic !== undefined ? data.mitre_tactic : existing.mitre_tactic,
      now,
      id
    );

    return this.getRule(id);
  },

  deleteRule(id) {
    const db = getDatabase();
    const existing = this.getRule(id);
    if (!existing) return false;

    db.prepare('DELETE FROM detection_rules WHERE id = ?').run(id);
    return true;
  },

  listAlerts() {
    const db = getDatabase();
    return db.prepare(`
      SELECT da.*, dr.name AS rule_name
      FROM detection_alerts da
      LEFT JOIN detection_rules dr ON da.rule_id = dr.id
      ORDER BY da.created_at DESC
      LIMIT 100
    `).all();
  }
};

// ── Alert Service ──
const alertService = {
  listAlerts(filters = {}) {
    const db = getDatabase();
    return alertManager.listAlerts(db, filters);
  },

  getAlert(id) {
    const db = getDatabase();
    return alertManager.getAlert(id, db);
  },

  updateStatus(id, newStatus, userEmail) {
    const db = getDatabase();
    return alertManager.updateAlertStatus(id, newStatus, userEmail, db);
  }
};

// ── Security Event Service ──
const eventService = {
  listEvents(filters = {}) {
    const db = getDatabase();
    const whereClauses = [];
    const params = [];

    if (filters.event_type) {
      whereClauses.push('event_type = ?');
      params.push(filters.event_type.toUpperCase());
    }
    if (filters.source) {
      whereClauses.push('source = ?');
      params.push(filters.source.toLowerCase());
    }
    if (filters.severity) {
      whereClauses.push('severity = ?');
      params.push(filters.severity.toLowerCase());
    }
    if (filters.source_ip) {
      whereClauses.push('source_ip = ?');
      params.push(filters.source_ip);
    }
    if (filters.asset_id) {
      whereClauses.push('asset_id = ?');
      params.push(filters.asset_id);
    }
    if (filters.q) {
      whereClauses.push('(event_description LIKE ? OR source_ip LIKE ? OR username LIKE ? OR hostname LIKE ?)');
      const q = `%${filters.q}%`;
      params.push(q, q, q, q);
    }

    const whereSQL = whereClauses.length > 0 ? `WHERE ${whereClauses.join(' AND ')}` : '';
    const totalRow = db.prepare(`SELECT COUNT(*) as count FROM security_events ${whereSQL}`).get(...params);
    const total = totalRow ? totalRow.count : 0;

    const limit = Math.min(Math.max(parseInt(filters.limit || '50', 10), 1), 200);
    const offset = Math.max(parseInt(filters.offset || '0', 10), 0);

    const events = db.prepare(`
      SELECT * FROM security_events
      ${whereSQL}
      ORDER BY created_at DESC
      LIMIT ? OFFSET ?
    `).all(...params, limit, offset);

    return { total, events };
  },

  getEvent(id) {
    const db = getDatabase();
    return db.prepare('SELECT * FROM security_events WHERE id = ?').get(id) || null;
  }
};

// ── Correlation Service ──
const correlationService = {
  listGroups(filters = {}) {
    const db = getDatabase();
    return correlationEngine.listCorrelationGroups(db, filters);
  },

  getGroup(id) {
    const db = getDatabase();
    const group = db.prepare('SELECT * FROM correlation_groups WHERE id = ?').get(id);
    if (!group) return null;
    return {
      ...group,
      shared_indicators: group.shared_indicators ? JSON.parse(group.shared_indicators) : [],
      affected_assets: group.affected_assets ? JSON.parse(group.affected_assets) : [],
      related_event_ids: group.related_event_ids ? JSON.parse(group.related_event_ids) : [],
      related_alert_ids: group.related_alert_ids ? JSON.parse(group.related_alert_ids) : []
    };
  }
};

// ── Notifications Service ──
const notificationService = {
  listNotifications(limit = 50) {
    const db = getDatabase();
    const notifs = db.prepare('SELECT * FROM notifications ORDER BY created_at DESC LIMIT ?').all(limit);
    const unreadCount = db.prepare('SELECT COUNT(*) AS count FROM notifications WHERE is_read = 0').get().count;
    return { notifications: notifs, unreadCount };
  },

  markRead(id) {
    const db = getDatabase();
    db.prepare('UPDATE notifications SET is_read = 1 WHERE id = ?').run(id);
    return true;
  },

  markAllRead() {
    const db = getDatabase();
    db.prepare('UPDATE notifications SET is_read = 1 WHERE is_read = 0').run();
    return true;
  },

  createNotification({ title, message, type = 'info', link = null, userId = null }) {
    const db = getDatabase();
    const id = 'notif-' + crypto.randomUUID().slice(0, 8);
    const now = new Date().toISOString();

    db.prepare(`
      INSERT INTO notifications (id, user_id, title, message, type, is_read, link, created_at)
      VALUES (?, ?, ?, ?, ?, 0, ?, ?)
    `).run(id, userId, title, message, type, link, now);

    return db.prepare('SELECT * FROM notifications WHERE id = ?').get(id);
  }
};

// ── SOAR & Response Actions Service ──
const soarService = {
  recordAction({ actionType, target, incidentId = null, actorId = null, actorEmail, actorRole, status = 'contained', resultMessage, approvedBy = null }) {
    const db = getDatabase();
    const id = 'soar-' + crypto.randomUUID().slice(0, 8);
    const now = new Date().toISOString();

    db.prepare(`
      INSERT INTO response_actions (
        id, action_type, target, incident_id, actor_id, actor_email, actor_role,
        status, result_message, approved_by, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(id, actionType, target, incidentId, actorId, actorEmail, actorRole, status, resultMessage, approvedBy, now);

    return db.prepare('SELECT * FROM response_actions WHERE id = ?').get(id);
  },

  getStatus() {
    const db = getDatabase();
    const blockedIps = db.prepare("SELECT target FROM response_actions WHERE action_type = 'block_ip' AND status = 'contained'").all().map(r => r.target);
    const isolatedHosts = db.prepare("SELECT target FROM response_actions WHERE action_type = 'isolate_host' AND status = 'contained'").all().map(r => r.target);
    const revokedUsers = db.prepare("SELECT target FROM response_actions WHERE action_type = 'revoke_user' AND status = 'contained'").all().map(r => r.target);

    return {
      blockedIpsCount: blockedIps.length,
      isolatedHostsCount: isolatedHosts.length,
      revokedUsersCount: revokedUsers.length,
      soarRules: {
        blockedIps,
        isolatedHosts,
        revokedUsers
      }
    };
  }
};

// ── Phase 4: Threat Intelligence & Vulnerability Services ──
const vulnerabilityService = {
  list(filters = {}) {
    const db = getDatabase();
    const mgr = new VulnerabilityManager(db);
    return mgr.listVulnerabilities(filters);
  },

  getById(id) {
    const db = getDatabase();
    const mgr = new VulnerabilityManager(db);
    return mgr.getVulnerability(id);
  },

  create(data) {
    const db = getDatabase();
    const mgr = new VulnerabilityManager(db);
    return mgr.upsertVulnerability(data);
  },

  bindAsset(assetId, vulnId, details = {}) {
    const db = getDatabase();
    const mgr = new VulnerabilityManager(db);
    return mgr.bindToAsset(assetId, vulnId, details);
  },

  updateStatus(assetId, vulnId, status, notes = '') {
    const db = getDatabase();
    const mgr = new VulnerabilityManager(db);
    return mgr.updateRemediationStatus(assetId, vulnId, status, notes);
  }
};

const riskService = {
  assessAsset(assetId, options = {}) {
    const db = getDatabase();
    const engine = new RiskEngine(db);
    return engine.assessAssetRisk(assetId, options);
  },

  getLatestAssessment(assetId) {
    const db = getDatabase();
    const engine = new RiskEngine(db);
    return engine.getLatestAssessment(assetId);
  },

  getAllAssessments() {
    const db = getDatabase();
    const engine = new RiskEngine(db);
    return engine.assessAllAssets();
  },

  getPlatformSummary() {
    const db = getDatabase();
    const engine = new RiskEngine(db);
    return engine.getPlatformRiskSummary();
  }
};

const stixService = {
  importBundle(bundleRaw) {
    const db = getDatabase();
    const engine = new StixEngine(db);
    return engine.importBundle(bundleRaw);
  },

  exportBundle(options = {}) {
    const db = getDatabase();
    const engine = new StixEngine(db);
    return engine.exportBundle(options);
  }
};

const threatEnrichmentService = {
  enrich(indicator, options = {}) {
    const db = getDatabase();
    const enricher = new ThreatEnricher(db);
    return enricher.enrich(indicator, options);
  },

  enrichBatch(indicators = []) {
    const db = getDatabase();
    const enricher = new ThreatEnricher(db);
    return enricher.enrichBatch(indicators);
  }
};

const relationshipService = {
  traceAttackPath(query = {}) {
    const db = getDatabase();
    const engine = new RelationshipEngine(db);
    return engine.traceAttackPath(query);
  },

  listRelationships(filters = {}) {
    const db = getDatabase();
    const engine = new RelationshipEngine(db);
    return engine.listRelationships(filters);
  },

  recordRelationship(rel) {
    const db = getDatabase();
    const engine = new RelationshipEngine(db);
    return engine.recordRelationship(rel);
  }
};

const decisionService = {
  generateRecommendations() {
    const db = getDatabase();
    const engine = new DecisionEngine(db);
    return engine.generateRecommendations();
  },

  listRecommendations(filters = {}) {
    const db = getDatabase();
    const engine = new DecisionEngine(db);
    return engine.listRecommendations(filters);
  },

  prioritizeIncidents() {
    const db = getDatabase();
    const engine = new DecisionEngine(db);
    return engine.prioritizeIncidents();
  }
};

const mitreService = {
  listTactics() {
    const engine = new MitreAttackEngine();
    return engine.listTactics();
  },

  listTechniques() {
    const engine = new MitreAttackEngine();
    return engine.listTechniques();
  },

  getTechnique(id) {
    const engine = new MitreAttackEngine();
    return engine.getTechnique(id);
  },

  classifyProvenance(item) {
    const engine = new MitreAttackEngine();
    return engine.classifyProvenance(item);
  }
};

// ── Full System Data Export Service ──
const exportService = {
  getFullExport() {
    const db = getDatabase();
    return {
      platform: 'SENTIQ - Unified Cyber Defense Platform',
      exportTimestamp: new Date().toISOString(),
      schemaVersion: '2.0.0-sqlite',
      counts: {
        incidents: db.prepare('SELECT COUNT(*) AS c FROM incidents').get().c,
        threats: db.prepare('SELECT COUNT(*) AS c FROM threat_indicators').get().c,
        assets: db.prepare('SELECT COUNT(*) AS c FROM assets').get().c,
        rules: db.prepare('SELECT COUNT(*) AS c FROM detection_rules').get().c,
        soarActions: db.prepare('SELECT COUNT(*) AS c FROM response_actions').get().c,
        auditLogs: db.prepare('SELECT COUNT(*) AS c FROM audit_logs').get().c
      },
      data: {
        incidents: db.prepare('SELECT * FROM incidents ORDER BY created_at DESC').all(),
        threatIndicators: db.prepare('SELECT * FROM threat_indicators ORDER BY created_at DESC').all(),
        assets: db.prepare('SELECT * FROM assets ORDER BY created_at DESC').all(),
        detectionRules: db.prepare('SELECT * FROM detection_rules ORDER BY created_at DESC').all(),
        responseActions: db.prepare('SELECT * FROM response_actions ORDER BY created_at DESC').all(),
        auditLogs: db.prepare('SELECT id, action, severity, user_email, user_role, ip_address, created_at FROM audit_logs ORDER BY created_at DESC LIMIT 200').all()
      }
    };
  }
};

// ── Phase 5: Controlled Incident Response, Playbooks & Remediation ──
const responseService = {
  createAction(params, user) {
    const db = getDatabase();
    const lib = new ResponseLibrary(db);
    return lib.createAction(params, user);
  },

  getAction(id) {
    const db = getDatabase();
    const lib = new ResponseLibrary(db);
    return lib.getAction(id);
  },

  listActions(filters = {}) {
    const db = getDatabase();
    const lib = new ResponseLibrary(db);
    return lib.listActions(filters);
  },

  approveAction(id, user, comments = '') {
    const db = getDatabase();
    const lib = new ResponseLibrary(db);
    return lib.approveAction(id, user, comments);
  },

  rejectAction(id, user, reason) {
    const db = getDatabase();
    const lib = new ResponseLibrary(db);
    return lib.rejectAction(id, user, reason);
  },

  async executeAction(id, user, options = {}) {
    const db = getDatabase();
    const exec = new SoarExecutionEngine(db);
    return exec.executeAction(id, user, options);
  },

  async verifyAction(id, options = {}) {
    const db = getDatabase();
    const verif = new VerificationEngine(db);
    return verif.verifyAction(id, options);
  },

  async rollbackAction(id, user) {
    const db = getDatabase();
    const exec = new SoarExecutionEngine(db);
    return exec.rollbackAction(id, user);
  },

  getPendingApprovals() {
    const db = getDatabase();
    return db.prepare(`
      SELECT ra.*, aa.required_role, aa.expires_at AS approval_deadline
      FROM response_actions ra
      LEFT JOIN action_approvals aa ON ra.id = aa.action_id
      WHERE ra.status = 'PENDING_APPROVAL'
      ORDER BY ra.created_at DESC
    `).all();
  },

  getResponseMetrics() {
    const db = getDatabase();
    const totalActions = db.prepare('SELECT COUNT(*) AS c FROM response_actions').get().c;
    const pendingApprovals = db.prepare("SELECT COUNT(*) AS c FROM response_actions WHERE status = 'PENDING_APPROVAL'").get().c;
    const approvedActions = db.prepare("SELECT COUNT(*) AS c FROM response_actions WHERE status = 'APPROVED'").get().c;
    const executedActions = db.prepare("SELECT COUNT(*) AS c FROM response_actions WHERE status IN ('EXECUTED', 'VERIFIED')").get().c;
    const failedActions = db.prepare("SELECT COUNT(*) AS c FROM response_actions WHERE status = 'FAILED'").get().c;
    const verifiedActions = db.prepare("SELECT COUNT(*) AS c FROM response_actions WHERE verification_status = 'VERIFIED'").get().c;
    const unverifiedActions = db.prepare("SELECT COUNT(*) AS c FROM response_actions WHERE verification_status = 'UNVERIFIED'").get().c;
    const activePlaybooks = db.prepare('SELECT COUNT(*) AS c FROM playbooks WHERE is_active = 1').get().c;
    const playbookRuns = db.prepare('SELECT COUNT(*) AS c FROM playbook_runs').get().c;

    const remMgr = new RemediationManager(db);
    const overdueTasks = remMgr.getOverdueTasks().length;
    const totalRemediations = db.prepare('SELECT COUNT(*) AS c FROM remediation_tasks').get().c;
    const completedRemediations = db.prepare("SELECT COUNT(*) AS c FROM remediation_tasks WHERE status IN ('VERIFIED', 'CLOSED')").get().c;

    return {
      totalActions,
      pendingApprovals,
      approvedActions,
      executedActions,
      failedActions,
      verifiedActions,
      unverifiedActions,
      activePlaybooks,
      playbookRuns,
      overdueTasks,
      totalRemediations,
      completedRemediations,
      timestamp: new Date().toISOString()
    };
  }
};

const playbookService = {
  list(filters = {}) {
    const db = getDatabase();
    const engine = new PlaybookEngine(db);
    return engine.listPlaybooks(filters);
  },

  getById(id) {
    const db = getDatabase();
    const engine = new PlaybookEngine(db);
    return engine.getPlaybook(id);
  },

  async run(id, context, user) {
    const db = getDatabase();
    const engine = new PlaybookEngine(db);
    return engine.runPlaybook(id, context, user);
  },

  listRuns(filters = {}) {
    const db = getDatabase();
    const engine = new PlaybookEngine(db);
    return engine.listPlaybookRuns(filters);
  }
};

const remediationService = {
  create(data, user) {
    const db = getDatabase();
    const mgr = new RemediationManager(db);
    return mgr.createTask(data, user);
  },

  getById(id) {
    const db = getDatabase();
    const mgr = new RemediationManager(db);
    return mgr.getTask(id);
  },

  list(filters = {}) {
    const db = getDatabase();
    const mgr = new RemediationManager(db);
    return mgr.listTasks(filters);
  },

  update(id, data, user) {
    const db = getDatabase();
    const mgr = new RemediationManager(db);
    return mgr.updateTask(id, data, user);
  },

  attachEvidence(id, evidence, user) {
    const db = getDatabase();
    const mgr = new RemediationManager(db);
    return mgr.attachEvidence(id, evidence, user);
  },

  verify(id, user, options = {}) {
    const db = getDatabase();
    const mgr = new RemediationManager(db);
    return mgr.verifyTask(id, user, options);
  },

  getOverdue() {
    const db = getDatabase();
    const mgr = new RemediationManager(db);
    return mgr.getOverdueTasks();
  }
};

const watchlistService = {
  list(itemType = null) {
    const db = getDatabase();
    let query = 'SELECT * FROM security_watchlists';
    const params = [];
    if (itemType) {
      query += ' WHERE item_type = ?';
      params.push(itemType.toLowerCase());
    }
    query += ' ORDER BY created_at DESC';
    return db.prepare(query).all(...params);
  },

  add(itemType, itemValue, reason, user) {
    const db = getDatabase();
    const id = `wl-${crypto.randomUUID()}`;
    db.prepare(`
      INSERT INTO security_watchlists (id, item_type, item_value, reason, added_by, created_at)
      VALUES (?, ?, ?, ?, ?, datetime('now'))
      ON CONFLICT(item_type, item_value) DO UPDATE SET reason = excluded.reason
    `).run(id, itemType.toLowerCase(), itemValue.trim(), reason || 'Added via Analyst Console', user.email);
    return db.prepare('SELECT * FROM security_watchlists WHERE id = ?').get(id);
  },

  remove(id) {
    const db = getDatabase();
    return db.prepare('DELETE FROM security_watchlists WHERE id = ? OR item_value = ?').run(id, id);
  }
};

// ── Phase 6 Services ──

const anticipationService = {
  scanWarnings() {
    const db = getDatabase();
    const engine = new ThreatAnticipationEngine(db);
    return engine.scanAndGenerateWarnings();
  },

  listWarnings(filters = {}) {
    const db = getDatabase();
    const engine = new ThreatAnticipationEngine(db);
    return engine.getWarnings(filters);
  },

  getWarning(id) {
    const db = getDatabase();
    const engine = new ThreatAnticipationEngine(db);
    return engine.getWarningById(id);
  },

  updateWarningStatus(id, updateData, user) {
    const db = getDatabase();
    const engine = new ThreatAnticipationEngine(db);
    return engine.updateWarningStatus(id, updateData, user);
  },

  getMetrics() {
    const db = getDatabase();
    const engine = new ThreatAnticipationEngine(db);
    return engine.getMetrics();
  }
};

const trendService = {
  getTrends(options = {}) {
    const db = getDatabase();
    const engine = new HistoricalAnalyticsEngine(db);
    return engine.getSecurityTrends(options);
  }
};

const attackPathService = {
  getAttackPaths(options = {}) {
    const db = getDatabase();
    const engine = new AttackPathEngine(db);
    return engine.generateAttackPathGraph(options);
  }
};

const predictionService = {
  generateForecasts(options = {}) {
    const db = getDatabase();
    const engine = new PredictiveAnalyticsEngine(db);
    return engine.generateForecasts(options);
  },

  getForecasts(filters = {}) {
    const db = getDatabase();
    const engine = new PredictiveAnalyticsEngine(db);
    return engine.getForecasts(filters);
  }
};

const feedbackService = {
  submitFeedback(data, user) {
    const db = getDatabase();
    const engine = new ContinuousLearningEngine(db);
    return engine.submitFeedback(data, user);
  },

  listFeedback(filters = {}) {
    const db = getDatabase();
    const engine = new ContinuousLearningEngine(db);
    return engine.listFeedback(filters);
  },

  getFeedback(id) {
    const db = getDatabase();
    const engine = new ContinuousLearningEngine(db);
    return engine.getFeedbackById(id);
  },

  reviewFeedback(id, updateData, user) {
    const db = getDatabase();
    const engine = new ContinuousLearningEngine(db);
    return engine.reviewFeedback(id, updateData, user);
  }
};

const ruleImprovementService = {
  createSuggestion(data, user) {
    const db = getDatabase();
    const engine = new ContinuousLearningEngine(db);
    return engine.createSuggestion(data, user);
  },

  listSuggestions(filters = {}) {
    const db = getDatabase();
    const engine = new ContinuousLearningEngine(db);
    return engine.listSuggestions(filters);
  },

  getSuggestion(id) {
    const db = getDatabase();
    const engine = new ContinuousLearningEngine(db);
    return engine.getSuggestionById(id);
  },

  simulateReplay(id, options = {}) {
    const db = getDatabase();
    const engine = new ContinuousLearningEngine(db);
    return engine.simulateRuleReplay(id, options);
  },

  reviewSuggestion(id, updateData, user) {
    const db = getDatabase();
    const engine = new ContinuousLearningEngine(db);
    return engine.reviewSuggestion(id, updateData, user);
  },

  publishSuggestion(id, user) {
    const db = getDatabase();
    const engine = new ContinuousLearningEngine(db);
    return engine.publishSuggestion(id, user);
  },

  rollbackSuggestion(id, reason, user) {
    const db = getDatabase();
    const engine = new ContinuousLearningEngine(db);
    return engine.rollbackSuggestion(id, reason, user);
  }
};

const proactiveRecommendationService = {
  generateRecommendations() {
    const db = getDatabase();
    const engine = new ProactiveRecommendationEngine(db);
    return engine.generateProactiveRecommendations();
  },

  listRecommendations(filters = {}) {
    const db = getDatabase();
    const engine = new ProactiveRecommendationEngine(db);
    return engine.listRecommendations(filters);
  },

  getRecommendation(id) {
    const db = getDatabase();
    const engine = new ProactiveRecommendationEngine(db);
    return engine.getRecommendationById(id);
  },

  updateStatus(id, updateData, user) {
    const db = getDatabase();
    const engine = new ProactiveRecommendationEngine(db);
    return engine.updateRecommendationStatus(id, updateData, user);
  },

  acceptAndCreateRemediation(id, user) {
    const db = getDatabase();
    const engine = new ProactiveRecommendationEngine(db);
    return engine.acceptAndCreateRemediation(id, user);
  }
};

const dataQualityService = {
  runAudit() {
    const db = getDatabase();
    const engine = new DataQualityEngine(db);
    return engine.runAudit();
  }
};

// ── Phase 7 Services ──

const lifecycleService = {
  getCatalog() {
    const db = getDatabase();
    const orchestrator = new LifecycleOrchestrator(db);
    return orchestrator.getStageCatalog();
  },
  listStages() {
    return this.getCatalog();
  },
  processEvent(rawEvent, user) {
    const db = getDatabase();
    const orchestrator = new LifecycleOrchestrator(db);
    return orchestrator.processEventThroughLifecycle(rawEvent, user);
  },
  executeLifecyclePipeline(rawEvent, user) {
    return this.processEvent(rawEvent, user);
  },
  getLineage(entityType, entityId) {
    const db = getDatabase();
    const orchestrator = new LifecycleOrchestrator(db);
    return orchestrator.getLineageForEntity(entityType, entityId);
  },
  getEntityLineage(entityType, entityId) {
    return this.getLineage(entityType, entityId);
  }
};

const decisionOrchestrationService = {
  evaluateDecision(context, user) {
    const db = getDatabase();
    const engine = new DecisionOrchestrationEngine(db);
    return engine.evaluateDecisionForContext(context, user);
  },
  listDecisions(filters = {}) {
    const db = getDatabase();
    const engine = new DecisionOrchestrationEngine(db);
    return engine.listDecisions(filters);
  },
  getDecision(id) {
    const db = getDatabase();
    const engine = new DecisionOrchestrationEngine(db);
    return engine.getDecisionById(id);
  },
  routeAction(decisionId, options = {}, user) {
    if (options && options.role && !user) {
      user = options;
      options = {};
    }
    const db = getDatabase();
    const engine = new DecisionOrchestrationEngine(db);
    return engine.routeDecisionToAction(decisionId, options, user);
  }
};

const unifiedDashboardService = {
  getUnifiedIntelligence() {
    const db = getDatabase();
    const engine = new UnifiedDashboardEngine(db);
    return engine.getUnifiedIntelligence();
  },
  getUnifiedDashboard() {
    return this.getUnifiedIntelligence();
  }
};

const scenarioWorkflowService = {
  listScenarios() {
    return [
      { id: 'brute_force', name: 'Brute Force Attack Lifecycle' },
      { id: 'malicious_indicator', name: 'Malicious C2 Indicator Ingestion' },
      { id: 'vulnerable_asset', name: 'Critical Asset & KEV Exploit' },
      { id: 'emerging_threat', name: 'Emerging Threat Anticipation' }
    ];
  },
  runScenario(scenarioName, options = {}, user) {
    if (options && options.role && !user) {
      user = options;
      options = {};
    }
    const db = getDatabase();
    const runner = new ScenarioWorkflowRunner(db);
    if (scenarioName === 'brute_force' || scenarioName === 'workflow_1') {
      return runner.runBruteForceWorkflow(options, user);
    } else if (scenarioName === 'malicious_indicator' || scenarioName === 'workflow_2') {
      return runner.runMaliciousIndicatorWorkflow(options, user);
    } else if (scenarioName === 'vulnerable_asset' || scenarioName === 'workflow_3') {
      return runner.runVulnerableAssetWorkflow(options, user);
    } else if (scenarioName === 'emerging_threat' || scenarioName === 'workflow_4') {
      return runner.runEmergingThreatWorkflow(options, user);
    } else {
      throw new Error(`Unknown scenario workflow: ${scenarioName}`);
    }
  }
};

const dataConsistencyService = {
  runAudit() {
    const db = getDatabase();
    const engine = new DataConsistencyEngine(db);
    return engine.runConsistencyAudit();
  },
  runIntegrityAudit() {
    return this.runAudit();
  }
};

const performanceOptimizationService = {
  applyOptimizations() {
    const db = getDatabase();
    const engine = new PerformanceOptimizationEngine(db);
    return engine.applyOptimizations();
  },
  applyIndexes() {
    return this.applyOptimizations();
  },
  runBenchmark() {
    const db = getDatabase();
    const engine = new PerformanceOptimizationEngine(db);
    return engine.runBenchmark();
  },
  benchmarkQueries() {
    return this.runBenchmark();
  }
};

const systemHealthService = {
  getHealth() {
    const db = getDatabase();
    const manager = new SystemHealthManager(db);
    return manager.getHealthStatus();
  },
  getHealthStatus() {
    return this.getHealth();
  }
};

const reportingService = {
  getExecutiveReport(options = {}) {
    const db = getDatabase();
    const engine = new ReportingEngine(db);
    return engine.generateExecutiveReport(options);
  },
  generateExecutiveReport(options = {}) {
    return this.getExecutiveReport(options);
  },
  exportCSV(reportType = 'incidents') {
    const db = getDatabase();
    const engine = new ReportingEngine(db);
    const res = engine.exportToCSV(reportType);
    return typeof res === 'object' && res.csv_data ? res.csv_data : res;
  },
  exportDataset(type = 'incidents', format = 'json') {
    const db = getDatabase();
    const engine = new ReportingEngine(db);
    if (format === 'csv') {
      const res = engine.exportToCSV(type);
      return typeof res === 'object' && res.csv_data ? res.csv_data : res;
    } else {
      return engine.exportToJSON(type);
    }
  }
};

module.exports = {
  dashboardService,
  threatService,
  incidentService,
  assetService,
  ruleService,
  alertService,
  eventService,
  correlationService,
  notificationService,
  soarService,
  exportService,
  vulnerabilityService,
  riskService,
  stixService,
  threatEnrichmentService,
  relationshipService,
  decisionService,
  mitreService,
  responseService,
  playbookService,
  remediationService,
  watchlistService,
  anticipationService,
  trendService,
  attackPathService,
  predictionService,
  feedbackService,
  ruleImprovementService,
  proactiveRecommendationService,
  dataQualityService,
  lifecycleService,
  decisionOrchestrationService,
  unifiedDashboardService,
  scenarioWorkflowService,
  dataConsistencyService,
  performanceOptimizationService,
  systemHealthService,
  reportingService
};
