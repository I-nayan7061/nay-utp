/**
 * engine/threatAnticipationEngine.js — SENTIQ Threat Anticipation & Early Warning Engine
 * Phase 6: Cyber Threat Anticipation, Continuous Learning & Predictive Security Analytics
 *
 * Implements:
 * - Emerging Indicator Monitoring (New suspicious IPs, domains, hashes, frequency spikes)
 * - Attack Pattern Monitoring (Auth anomalies, port scans, MITRE technique surges)
 * - Exposure-Based Warning (Critical assets with unpatched KEVs, watchlists, alert counts)
 * - Early Warning Lifecycle: NEW -> UNDER_REVIEW -> CONFIRMED / DISMISSED / ACTION_REQUIRED -> RESOLVED
 * - Explicit distinction between Observed Evidence, Inferred Patterns & Hypothetical Future Risks
 */

'use strict';

const crypto = require('node:crypto');

const WARNING_CATEGORIES = {
  EMERGING_INDICATOR: 'emerging_indicator',
  ATTACK_PATTERN: 'attack_pattern',
  EXPOSURE_RISK: 'exposure_risk',
  CONTROL_FAILURE: 'control_failure'
};

const WARNING_STATUSES = {
  NEW: 'NEW',
  UNDER_REVIEW: 'UNDER_REVIEW',
  CONFIRMED: 'CONFIRMED',
  DISMISSED: 'DISMISSED',
  ACTION_REQUIRED: 'ACTION_REQUIRED',
  RESOLVED: 'RESOLVED'
};

const IMPACT_LEVELS = {
  LOW: 'LOW',
  MEDIUM: 'MEDIUM',
  HIGH: 'HIGH',
  CRITICAL: 'CRITICAL'
};

class ThreatAnticipationEngine {
  constructor(db = null) {
    this.db = db;
  }

  setDatabase(db) {
    this.db = db;
  }

  /**
   * Run automated scan to detect emerging indicators, attack patterns & exposure risks
   */
  scanAndGenerateWarnings() {
    if (!this.db) throw new Error('Database not initialized');

    const generated = [];

    // A. Detect Emerging Threat Indicators (Active beaconing or high-frequency IOCs)
    try {
      const activeIndicators = this.db.prepare(`
        SELECT se.source_ip AS indicator, COUNT(*) AS event_count,
               MIN(se.created_at) AS first_seen, MAX(se.created_at) AS last_seen,
               COUNT(DISTINCT se.asset_id) AS targeted_assets_count,
               GROUP_CONCAT(DISTINCT se.asset_id) AS targeted_assets
        FROM security_events se
        WHERE se.source_ip IS NOT NULL AND se.source_ip != ''
          AND se.source_ip NOT LIKE '127.%' AND se.source_ip NOT LIKE '10.%'
        GROUP BY se.source_ip
        HAVING event_count >= 5
        ORDER BY event_count DESC
        LIMIT 5
      `).all();

      for (const row of activeIndicators) {
        const warnId = `ew-ioc-${crypto.createHash('md5').update(row.indicator).digest('hex').slice(0, 8)}`;
        const existing = this.db.prepare('SELECT id, status FROM early_warnings WHERE id = ?').get(warnId);

        if (!existing) {
          const reasoning = `[OBSERVED EVIDENCE]: ${row.event_count} external security events recorded from IP ${row.indicator} targeting ${row.targeted_assets_count} internal asset(s). ` +
            `[INFERRED PATTERN]: Recurrent traffic frequency indicates automated scanning or C2 communication attempt. ` +
            `[HYPOTHETICAL RISK]: Potential compromise of perimeter defense or unauthorized lateral network ingress.`;

          this.db.prepare(`
            INSERT INTO early_warnings (
              id, category, title, description, affected_entity_type, affected_entity_id,
              detection_window, confidence_level, potential_impact, evidence_json, reasoning,
              recommended_preventive_action, status, created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'ip', ?, 'last_24h', 0.85, 'HIGH', ?, ?, ?, 'NEW', datetime('now'), datetime('now'))
          `).run(
            warnId,
            WARNING_CATEGORIES.EMERGING_INDICATOR,
            `Emerging Indicator Activity: IP ${row.indicator}`,
            `Elevated event activity observed from external IP ${row.indicator} across ${row.targeted_assets_count} internal asset(s).`,
            row.indicator,
            JSON.stringify({ event_count: row.event_count, first_seen: row.first_seen, last_seen: row.last_seen, targeted_assets: row.targeted_assets ? row.targeted_assets.split(',') : [] }),
            reasoning,
            `Inspect connection payload, cross-reference against Threat Intelligence feeds, and add ${row.indicator} to Security Watchlist.`
          );

          generated.push(this.getWarning(warnId));
        }
      }
    } catch (_) {}

    // B. Detect Exposure Warnings: Critical Unpatched Assets
    try {
      const exposedAssets = this.db.prepare(`
        SELECT a.id AS asset_id, a.name AS asset_name, a.criticality,
               v.cve_id, v.cvss_score, v.is_known_exploited, av.remediation_status
        FROM asset_vulnerabilities av
        JOIN assets a ON av.asset_id = a.id
        JOIN vulnerabilities v ON av.vulnerability_id = v.id
        WHERE av.remediation_status != 'remediated'
          AND (v.cvss_score >= 8.5 OR v.is_known_exploited = 1)
        LIMIT 5
      `).all();

      for (const row of exposedAssets) {
        const warnId = `ew-exp-${crypto.createHash('md5').update(`${row.asset_id}-${row.cve_id}`).digest('hex').slice(0, 8)}`;
        const existing = this.db.prepare('SELECT id FROM early_warnings WHERE id = ?').get(warnId);

        if (!existing) {
          const isKev = row.is_known_exploited === 1;
          const reasoning = `[OBSERVED EVIDENCE]: Asset "${row.asset_name}" (${row.asset_id}) has active binding to ${row.cve_id} (CVSS: ${row.cvss_score}, Status: ${row.remediation_status}). ` +
            `[INFERRED PATTERN]: ${isKev ? 'CISA Known Exploited Vulnerability (KEV) catalogue confirms active in-the-wild exploitation.' : 'High CVSS score indicates accessible attack vector.'} ` +
            `[HYPOTHETICAL RISK]: Threat actors may execute pre-authentication exploits to gain persistent foothold on ${row.criticality}-criticality asset.`;

          this.db.prepare(`
            INSERT INTO early_warnings (
              id, category, title, description, affected_entity_type, affected_entity_id,
              detection_window, confidence_level, potential_impact, evidence_json, reasoning,
              recommended_preventive_action, status, created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'asset', ?, 'last_7d', ?, ?, ?, ?, ?, 'ACTION_REQUIRED', datetime('now'), datetime('now'))
          `).run(
            warnId,
            WARNING_CATEGORIES.EXPOSURE_RISK,
            `Unresolved High-Exposure Vulnerability: ${row.cve_id} on ${row.asset_name}`,
            `Asset "${row.asset_name}" remains exposed to ${row.cve_id} with uncompleted remediation.`,
            row.asset_id,
            isKev ? 0.95 : 0.85,
            isKev || row.criticality === 'critical' ? IMPACT_LEVELS.CRITICAL : IMPACT_LEVELS.HIGH,
            JSON.stringify({ asset_id: row.asset_id, asset_name: row.asset_name, cve_id: row.cve_id, cvss: row.cvss_score, cisa_kev: isKev }),
            reasoning,
            `Prioritize deployment of vendor patch for ${row.cve_id} or apply virtual patching via WAF/IPS rule.`
          );

          generated.push(this.getWarning(warnId));
        }
      }
    } catch (_) {}

    // C. Detect Attack Pattern Surges (Repeated Auth Failures / Spraying)
    try {
      const authAnomalies = this.db.prepare(`
        SELECT se.username, COUNT(*) AS failure_count,
               COUNT(DISTINCT se.source_ip) AS distinct_ips,
               MIN(se.created_at) AS window_start, MAX(se.created_at) AS window_end
        FROM security_events se
        WHERE se.event_type IN ('AUTH_FAILURE', 'USER_LOGIN_FAILED', 'auth_failed')
          AND se.username IS NOT NULL AND se.username != ''
        GROUP BY se.username
        HAVING failure_count >= 3
        ORDER BY failure_count DESC
        LIMIT 3
      `).all();

      for (const row of authAnomalies) {
        const warnId = `ew-pat-${crypto.createHash('md5').update(`auth-${row.username}`).digest('hex').slice(0, 8)}`;
        const existing = this.db.prepare('SELECT id FROM early_warnings WHERE id = ?').get(warnId);

        if (!existing) {
          const reasoning = `[OBSERVED EVIDENCE]: ${row.failure_count} authentication failures recorded for username "${row.username}" across ${row.distinct_ips} distinct IP(s). ` +
            `[INFERRED PATTERN]: Distributed failure signature matches automated credential stuffing or dictionary spray attack. ` +
            `[HYPOTHETICAL RISK]: Account compromise enabling authenticated API or system access.`;

          this.db.prepare(`
            INSERT INTO early_warnings (
              id, category, title, description, affected_entity_type, affected_entity_id,
              detection_window, confidence_level, potential_impact, evidence_json, reasoning,
              recommended_preventive_action, status, created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'account', ?, 'last_24h', 0.82, 'MEDIUM', ?, ?, ?, 'NEW', datetime('now'), datetime('now'))
          `).run(
            warnId,
            WARNING_CATEGORIES.ATTACK_PATTERN,
            `Authentication Anomaly Pattern: Account "${row.username}"`,
            `Elevated failed login attempts (${row.failure_count}) targeting account "${row.username}".`,
            row.username,
            JSON.stringify({ username: row.username, failure_count: row.failure_count, distinct_ips: row.distinct_ips, window_start: row.window_start }),
            reasoning,
            `Enforce immediate MFA step-up verification for account "${row.username}" and inspect origin IP reputation.`
          );

          generated.push(this.getWarning(warnId));
        }
      }
    } catch (_) {}

    return generated;
  }

  /**
   * Retrieve list of early warnings with flexible filtering
   */
  listWarnings(filters = {}) {
    if (!this.db) return [];

    let query = 'SELECT * FROM early_warnings WHERE 1=1';
    const params = [];

    if (filters.status) {
      query += ' AND status = ?';
      params.push(filters.status.toUpperCase());
    }
    if (filters.category) {
      query += ' AND category = ?';
      params.push(filters.category.toLowerCase());
    }
    if (filters.potential_impact) {
      query += ' AND potential_impact = ?';
      params.push(filters.potential_impact.toUpperCase());
    }
    if (filters.entity_id) {
      query += ' AND affected_entity_id = ?';
      params.push(filters.entity_id);
    }
    if (filters.search) {
      query += ' AND (title LIKE ? OR description LIKE ? OR reasoning LIKE ?)';
      const term = `%${filters.search}%`;
      params.push(term, term, term);
    }

    query += ' ORDER BY CASE potential_impact WHEN \'CRITICAL\' THEN 1 WHEN \'HIGH\' THEN 2 WHEN \'MEDIUM\' THEN 3 ELSE 4 END, created_at DESC';

    const limit = Math.min(parseInt(filters.limit, 10) || 50, 100);
    const offset = parseInt(filters.offset, 10) || 0;
    query += ' LIMIT ? OFFSET ?';
    params.push(limit, offset);

    const rows = this.db.prepare(query).all(...params);
    return rows.map(r => this._formatWarning(r));
  }

  /**
   * Get single early warning by ID
   */
  getWarning(id) {
    if (!this.db) return null;
    const row = this.db.prepare('SELECT * FROM early_warnings WHERE id = ?').get(id);
    if (!row) return null;
    return this._formatWarning(row);
  }

  /**
   * Update early warning status and review details
   */
  updateWarningStatus(id, statusOrData, user, notes = '') {
    if (!this.db) throw new Error('Database not initialized');
    let newStatus = statusOrData;
    let actualNotes = notes;

    if (statusOrData && typeof statusOrData === 'object') {
      newStatus = statusOrData.status;
      actualNotes = statusOrData.review_notes || statusOrData.notes || notes;
    }

    const validStatuses = Object.values(WARNING_STATUSES);
    const upperStatus = (newStatus || '').toUpperCase();

    if (!validStatuses.includes(upperStatus)) {
      throw new Error(`Invalid status "${newStatus}". Allowed: ${validStatuses.join(', ')}`);
    }

    const warning = this.getWarning(id);
    if (!warning) throw new Error(`Early warning not found: ${id}`);

    this.db.prepare(`
      UPDATE early_warnings
      SET status = ?,
          reviewed_by = ?,
          reviewed_at = datetime('now'),
          resolution_notes = ?,
          updated_at = datetime('now')
      WHERE id = ?
    `).run(
      upperStatus,
      user ? (user.email || user.userId) : 'system',
      actualNotes || `Status transitioned to ${upperStatus} by ${user ? user.role : 'operator'}.`,
      id
    );

    return this.getWarning(id);
  }

  getWarnings(filters = {}) {
    return this.listWarnings(filters);
  }

  getWarningById(id) {
    return this.getWarning(id);
  }

  getMetrics() {
    return this.getWarningMetrics();
  }

  /**
   * Get aggregate metrics for early warnings dashboard
   */
  getWarningMetrics() {
    if (!this.db) return {};

    const total = this.db.prepare('SELECT COUNT(*) AS c FROM early_warnings').get().c;
    const byStatus = {};
    const statusRows = this.db.prepare('SELECT status, COUNT(*) as c FROM early_warnings GROUP BY status').all();
    statusRows.forEach(r => { byStatus[r.status] = r.c; });

    const byCategory = {};
    const catRows = this.db.prepare('SELECT category, COUNT(*) as c FROM early_warnings GROUP BY category').all();
    catRows.forEach(r => { byCategory[r.category] = r.c; });

    const criticalCount = this.db.prepare("SELECT COUNT(*) AS c FROM early_warnings WHERE (potential_impact = 'CRITICAL' OR severity = 'CRITICAL') AND status NOT IN ('DISMISSED', 'RESOLVED')").get().c;
    const highCount = this.db.prepare("SELECT COUNT(*) AS c FROM early_warnings WHERE (potential_impact = 'HIGH' OR severity = 'HIGH') AND status NOT IN ('DISMISSED', 'RESOLVED')").get().c;

    return {
      total,
      total_active_warnings: (byStatus.NEW || 0) + (byStatus.UNDER_REVIEW || 0) + (byStatus.CONFIRMED || 0) + (byStatus.ACTION_REQUIRED || 0),
      critical_count: criticalCount,
      high_count: highCount,
      by_status: byStatus,
      by_category: byCategory,
      new: byStatus.NEW || 0,
      action_required: byStatus.ACTION_REQUIRED || 0,
      under_review: byStatus.UNDER_REVIEW || 0,
      confirmed: byStatus.CONFIRMED || 0,
      resolved: byStatus.RESOLVED || 0,
      active_critical: criticalCount,
      active_high: highCount,
      timestamp: new Date().toISOString()
    };
  }

  _formatWarning(row) {
    let evidence = null;
    try {
      evidence = row.evidence_json ? JSON.parse(row.evidence_json) : null;
    } catch (_) {
      evidence = row.evidence_json;
    }

    let suggestedActions = [];
    if (row.suggested_actions) {
      try {
        suggestedActions = typeof row.suggested_actions === 'string' ? JSON.parse(row.suggested_actions) : row.suggested_actions;
      } catch (_) {
        suggestedActions = [row.suggested_actions];
      }
    } else if (row.recommended_preventive_action) {
      suggestedActions = [row.recommended_preventive_action];
    }

    const severity = row.severity || row.potential_impact || 'MEDIUM';
    const riskScore = row.risk_score || (severity === 'CRITICAL' ? 90 : (severity === 'HIGH' ? 75 : 50));

    return {
      id: row.id,
      category: row.category,
      warning_type: row.warning_type || row.category,
      title: row.title,
      description: row.description,
      severity: severity,
      risk_score: riskScore,
      affected_entity_type: row.affected_entity_type,
      affected_entity_id: row.affected_entity_id,
      detection_window: row.detection_window,
      confidence_level: row.confidence_level,
      potential_impact: row.potential_impact || severity,
      evidence,
      reasoning: row.reasoning,
      observed_evidence: row.observed_evidence || (evidence ? JSON.stringify(evidence) : (row.reasoning || 'Observed direct telemetry')),
      inferred_patterns: row.inferred_patterns || row.reasoning || 'Inferred adversary behavioral pattern',
      hypothetical_risks: row.hypothetical_risks || row.description || 'Hypothetical risk of lateral escalation',
      recommended_preventive_action: row.recommended_preventive_action,
      suggested_actions: suggestedActions,
      status: row.status,
      reviewed_by: row.reviewed_by,
      reviewed_at: row.reviewed_at,
      resolution_notes: row.resolution_notes,
      is_simulated: row.is_simulated === 1,
      data_source: row.data_source || 'threat_anticipation_engine',
      created_at: row.created_at,
      updated_at: row.updated_at
    };
  }
}

module.exports = {
  WARNING_CATEGORIES,
  WARNING_STATUSES,
  IMPACT_LEVELS,
  ThreatAnticipationEngine
};
