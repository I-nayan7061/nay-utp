/**
 * engine/decisionEngine.js — SENTIQ Explainable Security Decision Engine
 * Phase 4: Threat Intelligence, Vulnerability Assessment & Decision Engine
 *
 * Implements:
 * 1. Deterministic, evidence-backed security recommendations:
 *    - Concrete supporting evidence, audit trail & rationale
 *    - Expected risk reduction benefit & operational impact analysis
 *    - Granular authorization tiering (analyst, soc-manager, security-admin, ciso)
 *    - Actionable remediation playbooks (Zero ungrounded hallucinations, zero silent destructive actions)
 * 2. Multi-factor Risk-Based Incident Prioritization:
 *    - Composite priority score: Severity (35%), Asset Criticality (25%),
 *      Exploitation Evidence (15%), Threat Intel (15%), Detection Confidence (10%)
 */

'use strict';

const crypto = require('node:crypto');

const SEVERITY_WEIGHTS = {
  critical: 100,
  high: 75,
  medium: 50,
  low: 25
};

const CRITICALITY_SCORES = {
  critical: 100,
  high: 75,
  medium: 50,
  low: 25
};

class DecisionEngine {
  constructor(db = null) {
    this.db = db;
  }

  setDatabase(db) {
    this.db = db;
  }

  /**
   * Synthesize explainable recommendations for all assets and active vulnerabilities
   */
  generateRecommendations() {
    if (!this.db) return [];

    const recommendations = [];

    // 1. Scan for unpatched CISA KEV or Critical/High vulnerabilities -> Patch Recommendations
    const vulnCandidates = this.db.prepare(`
      SELECT v.*, av.asset_id, av.remediation_status, a.name AS asset_name, a.criticality AS asset_crit, a.ip AS asset_ip
      FROM asset_vulnerabilities av
      JOIN vulnerabilities v ON av.vulnerability_id = v.id
      JOIN assets a ON av.asset_id = a.id
      WHERE av.remediation_status IN ('unpatched', 'patching') AND (v.known_exploited = 1 OR v.cvss_score >= 7.0)
    `).all();

    for (const kv of vulnCandidates) {
      const recId = `rec-patch-${kv.asset_id}-${kv.cve_id.toLowerCase()}`;
      const isCritical = kv.known_exploited === 1 || kv.cvss_score >= 9.0;
      recommendations.push({
        id: recId,
        title: `${isCritical ? 'Emergency' : 'Priority'} Patch Deployment: ${kv.cve_id} on ${kv.asset_name}`,
        recommendation_type: 'patch',
        priority: isCritical ? 'critical' : 'high',
        target_entity_type: 'asset',
        target_entity_id: kv.asset_id,
        supporting_evidence: {
          cve_id: kv.cve_id,
          cvss_score: kv.cvss_score,
          epss_score: kv.epss_score,
          cisa_kev: kv.known_exploited === 1,
          cisa_kev_date: kv.cisa_kev_date,
          asset_criticality: kv.asset_crit,
          current_status: kv.remediation_status
        },
        rationale: `Vulnerability ${kv.cve_id} (CVSS ${kv.cvss_score}) ${kv.known_exploited === 1 ? 'is actively exploited in the wild (CISA KEV)' : 'presents severe exposure'}. Host "${kv.asset_name}" is currently ${kv.remediation_status}.`,
        expected_benefit: `Reduces asset risk score significantly and eliminates active remote exploit vector.`,
        potential_impact: `May require scheduled maintenance window or service restart of ${kv.affected_product || 'target service'}.`,
        required_authorization: (isCritical && kv.asset_crit === 'critical') ? 'ciso' : 'security-admin',
        suggested_steps: [
          `Review vendor bulletin and acquire verified patch for ${kv.cve_id}.`,
          `Validate update package in staging environment prior to production deployment.`,
          `Apply hotfix during authorized maintenance window.`,
          `Verify remediation status transition to 'mitigated' or 'remediated' in SENTIQ asset inventory.`
        ],
        confidence: 98,
        status: 'active'
      });
    }

    // 2. Scan for active C2 beacon, exfiltration or malicious IOCs -> Containment Recommendations
    const activeIocs = this.db.prepare(`
      SELECT DISTINCT ti.*
      FROM threat_indicators ti
      WHERE ti.classification = 'known_malicious' OR ti.severity = 'critical'
      LIMIT 5
    `).all();

    for (const ioc of activeIocs) {
      const recId = `rec-contain-${ioc.id}`;
      recommendations.push({
        id: recId,
        title: `Perimeter Containment: Block Malicious IP ${ioc.indicator_value}`,
        recommendation_type: 'containment',
        priority: 'high',
        target_entity_type: 'indicator',
        target_entity_id: ioc.id,
        supporting_evidence: {
          indicator: ioc.indicator_value,
          classification: ioc.classification,
          threat_type: ioc.threat_type,
          actor: ioc.actor
        },
        rationale: `Threat intelligence confirms active malicious adversary infrastructure (${ioc.indicator_value}) attributed to ${ioc.actor || 'adversary'}.`,
        expected_benefit: `Immediately severs external command-and-control channel, preventing secondary stage payload delivery and data exfiltration.`,
        potential_impact: `Zero impact on legitimate operational traffic; restricted exclusively to confirmed malicious IP.`,
        required_authorization: 'soc-manager',
        suggested_steps: [
          `Trigger SOAR containment playbook action 'block_ip' for ${ioc.indicator_value}.`,
          `Audit proxy and firewall logs for any additional historical sessions with ${ioc.indicator_value}.`,
          `Perform memory inspection on any endpoints with observed traffic to ${ioc.indicator_value}.`
        ],
        confidence: 95,
        status: 'active'
      });
    }

    // 3. Scan for brute force attacks -> Credential Rotation / MFA Recommendation
    const bfAlerts = this.db.prepare(`
      SELECT * FROM detection_alerts
      WHERE rule_id IN ('rule-1', 'CR-001') AND status NOT IN ('closed', 'false_positive')
      LIMIT 3
    `).all();

    for (const bf of bfAlerts) {
      const recId = `rec-mfa-${bf.id}`;
      recommendations.push({
        id: recId,
        title: `Enforce MFA and Lockout Policies against Brute-Force Origin ${bf.source_ip || 'External'}`,
        recommendation_type: 'credential_rotation',
        priority: 'high',
        target_entity_type: 'alert',
        target_entity_id: bf.id,
        supporting_evidence: {
          alert_id: bf.id,
          source_ip: bf.source_ip,
          rule_name: bf.rule_name,
          mitre_technique: 'T1110.001'
        },
        rationale: `Sustained credential stuffing / brute-force authentication failures observed originating from ${bf.source_ip}.`,
        expected_benefit: `Prevents account takeover and unauthorized lateral movement via compromised passwords.`,
        potential_impact: `Targeted accounts may require self-service or helpdesk password reset.`,
        required_authorization: 'soc-manager',
        suggested_steps: [
          `Identify targeted usernames in auth telemetry logs.`,
          `Force session termination and credential reset for targeted accounts.`,
          `Verify FIDO2 / TOTP multi-factor authentication enforcement.`,
          `Add ${bf.source_ip} to perimeter edge rate-limiting throttle.`
        ],
        confidence: 90,
        status: 'active'
      });
    }

    // Persist recommendations in database
    const insRec = this.db.prepare(`
      INSERT OR REPLACE INTO security_recommendations (
        id, title, recommendation_type, priority, target_entity_type, target_entity_id,
        supporting_evidence_json, rationale, expected_benefit, potential_impact,
        required_authorization, suggested_steps_json, confidence, status, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'), datetime('now'))
    `);

    for (const r of recommendations) {
      try {
        insRec.run(
          r.id,
          r.title,
          r.recommendation_type,
          r.priority,
          r.target_entity_type,
          r.target_entity_id,
          JSON.stringify(r.supporting_evidence),
          r.rationale,
          r.expected_benefit,
          r.potential_impact,
          r.required_authorization,
          JSON.stringify(r.suggested_steps),
          r.confidence,
          r.status
        );
      } catch (_) {}
    }

    return recommendations;
  }

  /**
   * List stored security recommendations
   */
  listRecommendations(filters = {}) {
    if (!this.db) return [];

    let query = 'SELECT * FROM security_recommendations WHERE 1=1';
    const params = [];

    if (filters.priority) {
      query += ' AND priority = ?';
      params.push(filters.priority.toLowerCase());
    }
    if (filters.status) {
      query += ' AND status = ?';
      params.push(filters.status.toLowerCase());
    }

    query += " ORDER BY CASE priority WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END LIMIT ?";
    params.push(filters.limit || 50);

    const rows = this.db.prepare(query).all(...params);
    return rows.map(r => ({
      ...r,
      supporting_evidence: JSON.parse(r.supporting_evidence_json || '{}'),
      suggested_steps: JSON.parse(r.suggested_steps_json || '[]')
    }));
  }

  /**
   * Composite Risk-Based Incident Prioritization
   * Evaluates all open incidents and computes deterministic prioritization scores
   */
  prioritizeIncidents() {
    if (!this.db) return [];

    const incidents = this.db.prepare(`
      SELECT * FROM incidents
      WHERE status NOT IN ('closed', 'resolved')
      ORDER BY created_at DESC
    `).all();

    const scoredIncidents = [];

    for (const inc of incidents) {
      // 1. Severity Score (35%)
      const sevKey = (inc.severity || 'medium').toLowerCase();
      const sSev = SEVERITY_WEIGHTS[sevKey] || 50;

      // 2. Asset Criticality Score (25%)
      const assets = this.db.prepare(`
        SELECT a.criticality
        FROM incident_assets ia
        JOIN assets a ON ia.asset_id = a.id
        WHERE ia.incident_id = ?
      `).all(inc.id);

      let maxAssetScore = 50; // default medium if no asset explicitly mapped
      for (const a of assets) {
        const cScore = CRITICALITY_SCORES[a.criticality.toLowerCase()] || 50;
        if (cScore > maxAssetScore) maxAssetScore = cScore;
      }

      // 3. Exploitation Evidence (15%)
      // Check if any correlated alert or linked asset has CISA KEV or confirmed IOC
      let sExploit = 30; // baseline
      try {
        const hasKevVuln = this.db.prepare(`
          SELECT COUNT(*) AS count
          FROM incident_assets ia
          JOIN asset_vulnerabilities av ON ia.asset_id = av.asset_id
          JOIN vulnerabilities v ON av.vulnerability_id = v.id
          WHERE ia.incident_id = ? AND v.known_exploited = 1
        `).get(inc.id).count;

        const hasIoc = this.db.prepare(`
          SELECT COUNT(*) AS count
          FROM incident_indicators
          WHERE incident_id = ?
        `).get(inc.id).count;

        if (hasKevVuln > 0 || hasIoc > 0) {
          sExploit = 100;
        } else {
          // Multiple alerts check
          const alertCount = this.db.prepare('SELECT COUNT(*) AS count FROM detection_alerts WHERE incident_id = ?').get(inc.id).count;
          if (alertCount > 1) sExploit = 75;
        }
      } catch (_) {}

      // 4. Threat Intel Confidence (15%)
      let sTi = 30;
      try {
        const iocs = this.db.prepare(`
          SELECT ti.classification, ti.confidence
          FROM incident_indicators ii
          JOIN threat_indicators ti ON ii.indicator_id = ti.id
          WHERE ii.incident_id = ?
        `).all(inc.id);

        for (const ioc of iocs) {
          if (ioc.classification === 'known_malicious') {
            sTi = Math.max(sTi, 95);
          } else if (ioc.classification === 'suspicious') {
            sTi = Math.max(sTi, 70);
          }
        }
      } catch (_) {}

      // 5. Detection Confidence (10%)
      let sDet = 85;
      try {
        const avgConf = this.db.prepare(`
          SELECT AVG(confidence) AS avg_c FROM detection_alerts WHERE incident_id = ?
        `).get(inc.id);
        if (avgConf && avgConf.avg_c) sDet = Math.round(avgConf.avg_c);
      } catch (_) {}

      // Composite calculation
      const compositeScore = (
        sSev * 0.35 +
        maxAssetScore * 0.25 +
        sExploit * 0.15 +
        sTi * 0.15 +
        sDet * 0.10
      );

      const normalizedScore = Math.round(Math.min(100, Math.max(0, compositeScore)) * 10) / 10;

      let priorityTier = 'P4-Low';
      if (normalizedScore >= 85) priorityTier = 'P1-Critical';
      else if (normalizedScore >= 70) priorityTier = 'P2-High';
      else if (normalizedScore >= 50) priorityTier = 'P3-Medium';

      scoredIncidents.push({
        incident_id: inc.id,
        title: inc.title,
        severity: inc.severity,
        status: inc.status,
        composite_priority_score: normalizedScore,
        priority_tier: priorityTier,
        components: {
          severity_score: { weight: 0.35, value: sSev, contribution: Math.round(sSev * 0.35 * 10) / 10 },
          asset_criticality_score: { weight: 0.25, value: maxAssetScore, contribution: Math.round(maxAssetScore * 0.25 * 10) / 10 },
          exploitation_evidence: { weight: 0.15, value: sExploit, contribution: Math.round(sExploit * 0.15 * 10) / 10 },
          threat_intel_confidence: { weight: 0.15, value: sTi, contribution: Math.round(sTi * 0.15 * 10) / 10 },
          detection_confidence: { weight: 0.10, value: sDet, contribution: Math.round(sDet * 0.10 * 10) / 10 }
        },
        triage_recommendation: priorityTier === 'P1-Critical'
          ? 'Immediate SOC escalation required: High-criticality asset with active exploit indicators.'
          : 'Standard SOC queue processing based on established SLA.'
      });
    }

    // Sort descending by composite score
    scoredIncidents.sort((a, b) => b.composite_priority_score - a.composite_priority_score);

    return scoredIncidents;
  }
}

module.exports = {
  DecisionEngine
};
