/**
 * SENTIQ - Phase 6: Proactive Security Recommendation Engine
 * File: engine/proactiveRecommendationEngine.js
 * 
 * Synthesizes early warnings, predictive forecasts, and asset exposure to produce
 * prioritized, actionable defensive recommendations.
 * 
 * Manages recommendation lifecycle:
 * NEW -> UNDER_REVIEW -> ACCEPTED -> IN_PROGRESS -> COMPLETED -> VERIFIED (or REJECTED)
 * 
 * Connects directly to Phase 5 Remediation Tasks when an analyst/manager accepts a recommendation.
 */

'use strict';

class ProactiveRecommendationEngine {
  constructor(db) {
    this.db = db;
  }

  /**
   * Synthesize proactive recommendations from active warnings, predictions, and exposures
   */
  async generateProactiveRecommendations() {
    const generated = [];

    // 1. Check for Active Early Warnings needing Action
    const urgentWarnings = this.db.prepare(`
      SELECT * FROM early_warnings
      WHERE status IN ('NEW', 'CONFIRMED', 'ACTION_REQUIRED')
      AND potential_impact IN ('CRITICAL', 'HIGH')
      ORDER BY CASE potential_impact WHEN 'CRITICAL' THEN 1 ELSE 2 END, created_at DESC
      LIMIT 5
    `).all();

    for (const warning of urgentWarnings) {
      // Check if a recommendation already exists for this warning
      const existing = this.db.prepare(`
        SELECT id FROM security_recommendations WHERE warning_id = ?
      `).get(warning.id);

      if (!existing) {
        const id = 'rec-warn-' + Date.now().toString(36) + '-' + Math.random().toString(36).substring(2, 6);
        const pri = warning.potential_impact || 'HIGH';
        const confidence = pri === 'CRITICAL' ? 0.90 : 0.75;

        const stmt = this.db.prepare(`
          INSERT INTO security_recommendations (
            id, title, recommendation_type, priority, target_entity_type, target_entity_id,
            rationale, expected_benefit, potential_impact, confidence, status, warning_id,
            suggested_owner, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'NEW', ?, ?, datetime('now'), datetime('now'))
        `);

        stmt.run(
          id,
          `Mitigate Early Warning: ${warning.title}`,
          warning.category || 'THREAT_MITIGATION',
          pri,
          warning.affected_entity_type || 'asset',
          warning.affected_entity_id || 'unknown',
          warning.reasoning || warning.description || 'Pre-emptive response to emerging threat telemetry',
          'Proactive reduction of breach likelihood and lateral movement containment',
          pri === 'CRITICAL' ? 'HIGH' : 'MEDIUM',
          confidence,
          warning.id,
          'SOC Incident Response Team'
        );

        generated.push(this.getRecommendationById(id));
      }
    }

    // 2. Check for Active Internet-Facing Assets with Unpatched KEVs
    let exposedAssets = [];
    try {
      exposedAssets = this.db.prepare(`
        SELECT a.id, a.name, a.criticality, v.id as vuln_id, v.cve_id, v.title as vuln_title, v.cvss_score
        FROM assets a
        JOIN asset_vulnerabilities av ON av.asset_id = a.id AND av.remediation_status != 'remediated'
        JOIN vulnerabilities v ON v.id = av.vulnerability_id
        WHERE (coalesce(a.is_internet_facing, 0) = 1 OR a.name LIKE '%web%' OR a.type = 'cloud') AND (v.known_exploited = 1 OR v.cvss_score >= 8.5)
        LIMIT 5
      `).all();
    } catch (_) {
      exposedAssets = [];
    }

    for (const exp of exposedAssets) {
      const existing = this.db.prepare(`
        SELECT id FROM security_recommendations 
        WHERE title LIKE ? AND status NOT IN ('REJECTED', 'VERIFIED')
      `).get(`%${exp.cve_id}%${exp.name}%`);

      if (!existing) {
        const id = 'rec-exp-' + Date.now().toString(36) + '-' + Math.random().toString(36).substring(2, 6);
        this.db.prepare(`
          INSERT INTO security_recommendations (
            id, title, recommendation_type, priority, target_entity_type, target_entity_id,
            rationale, expected_benefit, potential_impact, confidence, status,
            suggested_owner, created_at, updated_at
          ) VALUES (?, ?, 'VULNERABILITY_MANAGEMENT', 'CRITICAL', 'asset', ?, ?, ?, 'HIGH', 0.95, 'NEW', ?, datetime('now'), datetime('now'))
        `).run(
          id,
          `Emergency Patch / Shield: ${exp.cve_id} on Internet-Facing Asset ${exp.name}`,
          exp.id,
          `High-severity exploit exposure on perimeter asset (${exp.cve_id}, CVSS: ${exp.cvss_score})`,
          'Direct prevention of unauthorized perimeter ingress and remote code execution',
          'Infrastructure Security Team'
        );
        generated.push(this.getRecommendationById(id));
      }
    }

    return generated;
  }

  /**
   * Get recommendation by ID
   */
  getRecommendationById(id) {
    const row = this.db.prepare('SELECT * FROM security_recommendations WHERE id = ?').get(id);
    if (!row) return null;
    return this._formatRecommendation(row);
  }

  _formatRecommendation(row) {
    return {
      id: row.id,
      title: row.title,
      category: row.recommendation_type || 'THREAT_MITIGATION',
      recommendation_type: row.recommendation_type || 'THREAT_MITIGATION',
      priority: row.priority || 'HIGH',
      effort: row.potential_impact || 'MEDIUM',
      risk_reduction: row.confidence ? Math.round(row.confidence * 100) : 80,
      target_entity_type: row.target_entity_type,
      target_entity_id: row.target_entity_id,
      rationale: row.rationale,
      expected_benefit: row.expected_benefit,
      suggested_owner: row.suggested_owner || 'SOC Incident Response Team',
      warning_id: row.warning_id,
      remediation_id: row.remediation_id,
      deadline: row.deadline,
      status: row.status,
      is_simulated: false,
      created_at: row.created_at,
      updated_at: row.updated_at
    };
  }

  /**
   * List recommendations with optional status and category filters
   */
  listRecommendations(filters = {}) {
    let sql = 'SELECT * FROM security_recommendations WHERE 1=1';
    const params = [];

    if (filters.status) {
      sql += ' AND status = ?';
      params.push(filters.status);
    }
    if (filters.priority) {
      sql += ' AND priority = ?';
      params.push(filters.priority);
    }
    if (filters.category || filters.recommendation_type) {
      sql += ' AND recommendation_type = ?';
      params.push(filters.category || filters.recommendation_type);
    }

    sql += ' ORDER BY created_at DESC LIMIT ?';
    params.push(filters.limit ? parseInt(filters.limit, 10) : 50);

    const rows = this.db.prepare(sql).all(...params);
    return rows.map(r => this._formatRecommendation(r));
  }

  /**
   * Update recommendation status and metadata
   */
  updateRecommendationStatus(id, { status, suggested_owner, deadline, notes }, user) {
    const validStatuses = ['NEW', 'UNDER_REVIEW', 'ACCEPTED', 'REJECTED', 'IN_PROGRESS', 'COMPLETED', 'VERIFIED'];
    if (!validStatuses.includes(status)) {
      throw new Error(`Invalid status: ${status}. Allowed: ${validStatuses.join(', ')}`);
    }

    const current = this.getRecommendationById(id);
    if (!current) {
      throw new Error(`Recommendation ${id} not found`);
    }

    let sql = 'UPDATE security_recommendations SET status = ?, updated_at = datetime(\'now\')';
    const params = [status];

    if (suggested_owner !== undefined) {
      sql += ', suggested_owner = ?';
      params.push(suggested_owner);
    }
    if (deadline !== undefined) {
      sql += ', deadline = ?';
      params.push(deadline);
    }

    sql += ' WHERE id = ?';
    params.push(id);

    this.db.prepare(sql).run(...params);
    return this.getRecommendationById(id);
  }

  /**
   * Accept recommendation and automatically dispatch a Phase 5 Remediation Task
   */
  async acceptAndCreateRemediation(id, user) {
    const rec = this.getRecommendationById(id);
    if (!rec) {
      throw new Error(`Recommendation ${id} not found`);
    }

    if (rec.remediation_id) {
      return {
        recommendation: rec,
        remediation_task_id: rec.remediation_id,
        already_dispatched: true
      };
    }

    const remId = 'rem-auto-' + Date.now().toString(36) + '-' + Math.random().toString(36).substring(2, 6);
    const assignedTo = rec.suggested_owner || user?.userId || 'soc-remediation-team';

    // Insert into remediation_tasks
    this.db.prepare(`
      INSERT INTO remediation_tasks (
        id, title, description, recommended_action, priority, status, assigned_to,
        created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, 'OPEN', ?, datetime('now'), datetime('now'))
    `).run(
      remId,
      `[Proactive Action] ${rec.title}`,
      `Auto-generated from Proactive Recommendation #${rec.id}. Category: ${rec.category}, Risk Reduction: ${rec.risk_reduction}%`,
      rec.title,
      (rec.priority || 'HIGH').toLowerCase(),
      assignedTo
    );

    // Update recommendation state
    this.db.prepare(`
      UPDATE security_recommendations
      SET status = 'IN_PROGRESS', remediation_id = ?, updated_at = datetime('now')
      WHERE id = ?
    `).run(remId, id);

    return {
      recommendation: this.getRecommendationById(id),
      remediation_task_id: remId,
      dispatched: true
    };
  }
}

module.exports = { ProactiveRecommendationEngine };
