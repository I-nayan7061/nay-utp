/**
 * engine/riskEngine.js — SENTIQ Asset Exposure & Explainable Risk Engine
 * Phase 4: Threat Intelligence, Vulnerability Assessment & Decision Engine
 *
 * Implements deterministic multi-factor Asset Risk Prioritization Scoring:
 * - Mathematical, reproducible formula bounded to [0.0 - 100.0]
 * - Factor weights: Criticality (20%), CVSS (20%), EPSS (15%), CISA KEV (15%),
 *   Threat Intel (10%), Active Alerts (10%), Open Incidents (10%)
 * - Categorized bands: Critical [85-100], High [70-84], Medium [40-69], Low [0-39]
 * - Complete factor decomposition & human-auditable mathematical explainability
 * - Historical assessment logging in SQLite
 */

'use strict';

const crypto = require('node:crypto');

const SCORING_MODEL_VERSION = 'v1.0-weighted';

const WEIGHTS = {
  asset_criticality: 0.20,
  cvss_severity: 0.20,
  epss_probability: 0.15,
  cisa_kev: 0.15,
  threat_intel: 0.10,
  active_alerts: 0.10,
  open_incidents: 0.10
};

const CRITICALITY_VALUES = {
  critical: 100,
  high: 75,
  medium: 50,
  low: 25
};

function categorizeRiskScore(score) {
  if (score >= 85.0) return 'critical';
  if (score >= 70.0) return 'high';
  if (score >= 40.0) return 'medium';
  return 'low';
}

class RiskEngine {
  constructor(db = null) {
    this.db = db;
    this.version = SCORING_MODEL_VERSION;
    this.weights = WEIGHTS;
  }

  setDatabase(db) {
    this.db = db;
  }

  /**
   * Assess dynamic risk score for a single asset
   * @param {string} assetId
   * @param {Object} options
   * @returns {Object} Complete risk assessment with factor breakdown and explanation
   */
  assessAssetRisk(assetId, options = {}) {
    if (!this.db) throw new Error('Database not initialized');

    const asset = this.db.prepare('SELECT * FROM assets WHERE id = ?').get(assetId);
    if (!asset) throw new Error(`Asset not found: ${assetId}`);

    // Factor 1: Asset Criticality (0 - 100)
    const critLevel = (asset.criticality || 'medium').toLowerCase();
    const fCriticality = CRITICALITY_VALUES[critLevel] || 50;

    // Factors 2, 3, 4: Vulnerabilities on Asset
    // Only unpatched or patching vulnerabilities contribute to active exploitability
    const activeVulns = this.db.prepare(`
      SELECT v.*, av.remediation_status
      FROM asset_vulnerabilities av
      JOIN vulnerabilities v ON av.vulnerability_id = v.id
      WHERE av.asset_id = ? AND av.remediation_status IN ('unpatched', 'patching')
    `).all(assetId);

    let maxCvss = 0.0;
    let maxEpss = 0.0;
    let hasKev = false;
    let kevVulnCount = 0;

    for (const v of activeVulns) {
      if (v.cvss_score > maxCvss) maxCvss = v.cvss_score;
      if (v.epss_score > maxEpss) maxEpss = v.epss_score;
      if (v.known_exploited === 1) {
        hasKev = true;
        kevVulnCount++;
      }
    }

    const fCvss = Math.min(100, maxCvss * 10); // CVSS 0-10 -> 0-100
    const fEpss = Math.min(100, maxEpss * 100); // EPSS 0.0-1.0 -> 0-100
    const fKev = hasKev ? 100 : 0; // CISA KEV Presence -> 100 or 0

    // Factor 5: Threat Intel Exposure (Active malicious IOCs targeting this asset IP or hostname)
    let fThreatIntel = 0;
    try {
      const tiMatches = this.db.prepare(`
        SELECT COUNT(DISTINCT ti.id) AS count
        FROM security_events se
        JOIN threat_indicators ti ON (se.matched_ioc_id = ti.id OR se.source_ip = ti.indicator_value)
        WHERE se.asset_id = ? OR se.dest_ip = ?
      `).get(assetId, asset.ip || '');
      const count = tiMatches ? tiMatches.count : 0;
      fThreatIntel = Math.min(100, count * 35); // 1 hit = 35, 2 hits = 70, 3+ hits = 100
    } catch (_) {}

    // Factor 6: Active Detection Alerts
    let fAlerts = 0;
    try {
      const alertCount = this.db.prepare(`
        SELECT COUNT(*) AS count
        FROM detection_alerts
        WHERE affected_asset_id = ? AND status NOT IN ('closed', 'false_positive')
      `).get(assetId).count;
      fAlerts = Math.min(100, alertCount * 25); // 4 active alerts = 100
    } catch (_) {}

    // Factor 7: Open Correlated Incidents
    let fIncidents = 0;
    try {
      const incCount = this.db.prepare(`
        SELECT COUNT(DISTINCT i.id) AS count
        FROM incident_assets ia
        JOIN incidents i ON ia.incident_id = i.id
        WHERE ia.asset_id = ? AND i.status NOT IN ('closed', 'resolved')
      `).get(assetId).count;
      fIncidents = Math.min(100, incCount * 50); // 2 open incidents = 100
    } catch (_) {}

    // Multi-factor weighted composite calculation
    const rawScore = (
      fCriticality * this.weights.asset_criticality +
      fCvss * this.weights.cvss_severity +
      fEpss * this.weights.epss_probability +
      fKev * this.weights.cisa_kev +
      fThreatIntel * this.weights.threat_intel +
      fAlerts * this.weights.active_alerts +
      fIncidents * this.weights.open_incidents
    );

    const score = Math.round(Math.min(100, Math.max(0, rawScore)) * 10) / 10;
    const category = categorizeRiskScore(score);

    // Factor Breakdown details
    const factorBreakdown = {
      asset_criticality: {
        weight: this.weights.asset_criticality,
        value: fCriticality,
        raw: critLevel,
        weighted_score: Math.round(fCriticality * this.weights.asset_criticality * 10) / 10
      },
      cvss_severity: {
        weight: this.weights.cvss_severity,
        value: fCvss,
        raw_max_cvss: maxCvss,
        weighted_score: Math.round(fCvss * this.weights.cvss_severity * 10) / 10
      },
      epss_probability: {
        weight: this.weights.epss_probability,
        value: fEpss,
        raw_max_epss: maxEpss,
        weighted_score: Math.round(fEpss * this.weights.epss_probability * 10) / 10
      },
      cisa_kev: {
        weight: this.weights.cisa_kev,
        value: fKev,
        known_exploited_count: kevVulnCount,
        weighted_score: Math.round(fKev * this.weights.cisa_kev * 10) / 10
      },
      threat_intel: {
        weight: this.weights.threat_intel,
        value: fThreatIntel,
        weighted_score: Math.round(fThreatIntel * this.weights.threat_intel * 10) / 10
      },
      active_alerts: {
        weight: this.weights.active_alerts,
        value: fAlerts,
        weighted_score: Math.round(fAlerts * this.weights.active_alerts * 10) / 10
      },
      open_incidents: {
        weight: this.weights.open_incidents,
        value: fIncidents,
        weighted_score: Math.round(fIncidents * this.weights.open_incidents * 10) / 10
      }
    };

    // Deterministic explanation text
    const explanation = `Asset "${asset.name}" evaluated with risk score ${score}/100 (${category.toUpperCase()}). ` +
      `Breakdown: Criticality (${critLevel.toUpperCase()}, contribution: ${factorBreakdown.asset_criticality.weighted_score}), ` +
      `Max Active CVSS: ${maxCvss} (contribution: ${factorBreakdown.cvss_severity.weighted_score}), ` +
      `Max EPSS: ${Math.round(maxEpss * 1000) / 10}% (contribution: ${factorBreakdown.epss_probability.weighted_score}), ` +
      `CISA KEV presence: ${hasKev ? 'YES' : 'NO'} (contribution: ${factorBreakdown.cisa_kev.weighted_score}), ` +
      `Active alerts/incidents contribution: ${Math.round((factorBreakdown.active_alerts.weighted_score + factorBreakdown.open_incidents.weighted_score) * 10) / 10}. ` +
      `[Note: This score is a normalized risk prioritization score for SOC triage, not a guaranteed probability of compromise.]`;

    // Recommend high-priority actions
    const recommendedActions = [];
    if (hasKev) {
      recommendedActions.push('Urgent: Apply emergency security patch or vendor mitigation for CISA KEV catalog vulnerability.');
    }
    if (fThreatIntel > 0) {
      recommendedActions.push('Enforce perimeter egress block against correlated malicious IOC indicators.');
    }
    if (fAlerts > 0) {
      recommendedActions.push('Triage and acknowledge unresolved SOC detection alerts affecting this host.');
    }
    if (critLevel === 'critical' && score >= 70) {
      recommendedActions.push('Elevate monitoring telemetry and isolate host if unauthorized lateral movement is detected.');
    }

    const assessmentId = `risk-${crypto.randomUUID()}`;
    const assessment = {
      id: assessmentId,
      asset_id: assetId,
      asset_name: asset.name,
      asset_ip: asset.ip,
      risk_score: score,
      risk_category: category,
      factor_scores: factorBreakdown,
      scoring_model_version: this.version,
      explanation,
      recommended_actions: recommendedActions,
      disclaimer: 'Risk Prioritization Score for SOC triage; not guaranteed compromise probability.',
      assessed_at: new Date().toISOString()
    };

    // Save to historical risk assessment table if persistence is enabled
    if (!options.dryRun) {
      try {
        this.db.prepare(`
          INSERT INTO asset_risk_assessments (
            id, asset_id, risk_score, risk_category, factor_scores_json,
            scoring_model_version, explanation, recommended_actions_json, assessed_by, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'system', datetime('now'))
        `).run(
          assessmentId,
          assetId,
          score,
          category,
          JSON.stringify(factorBreakdown),
          this.version,
          explanation,
          JSON.stringify(recommendedActions)
        );
      } catch (_) {}
    }

    return assessment;
  }

  /**
   * Assess risk across all inventory assets
   */
  assessAllAssets() {
    if (!this.db) return [];
    const assets = this.db.prepare('SELECT id FROM assets').all();
    return assets.map(a => this.assessAssetRisk(a.id));
  }

  /**
   * Get latest stored risk assessment for an asset
   */
  getLatestAssessment(assetId) {
    if (!this.db) return null;
    const row = this.db.prepare(`
      SELECT * FROM asset_risk_assessments
      WHERE asset_id = ?
      ORDER BY created_at DESC LIMIT 1
    `).get(assetId);

    if (!row) {
      // Compute on the fly if none stored
      return this.assessAssetRisk(assetId);
    }

    return {
      ...row,
      factor_scores: JSON.parse(row.factor_scores_json || '{}'),
      recommended_actions: JSON.parse(row.recommended_actions_json || '[]')
    };
  }

  /**
   * Platform-wide Risk Summary
   */
  getPlatformRiskSummary() {
    const assessments = this.assessAllAssets();
    const summary = {
      total_assets_assessed: assessments.length,
      critical_risk_count: 0,
      high_risk_count: 0,
      medium_risk_count: 0,
      low_risk_count: 0,
      average_risk_score: 0.0,
      highest_risk_asset: null,
      scoring_model: this.version
    };

    if (assessments.length === 0) return summary;

    let totalScore = 0;
    let maxAsset = null;

    for (const a of assessments) {
      totalScore += a.risk_score;
      if (a.risk_category === 'critical') summary.critical_risk_count++;
      else if (a.risk_category === 'high') summary.high_risk_count++;
      else if (a.risk_category === 'medium') summary.medium_risk_count++;
      else summary.low_risk_count++;

      if (!maxAsset || a.risk_score > maxAsset.risk_score) {
        maxAsset = a;
      }
    }

    summary.average_risk_score = Math.round((totalScore / assessments.length) * 10) / 10;
    summary.highest_risk_asset = maxAsset ? {
      id: maxAsset.asset_id,
      name: maxAsset.asset_name,
      risk_score: maxAsset.risk_score,
      category: maxAsset.risk_category
    } : null;

    return summary;
  }

  /**
   * Compare Before and After Risk Assessments (Phase 5 Remediation Verification)
   * @param {Object} before
   * @param {Object} after
   * @returns {Object} Comparative analysis report
   */
  compareRiskAssessments(before, after) {
    if (!before || !after) {
      return { error: 'Both before and after assessments are required for comparison.' };
    }

    const scoreDelta = Math.round((after.risk_score - before.risk_score) * 10) / 10;
    const reduced = scoreDelta < 0;

    const changedFactors = {};
    const beforeFactors = before.factor_scores || {};
    const afterFactors = after.factor_scores || {};

    for (const [key, bVal] of Object.entries(beforeFactors)) {
      const aVal = afterFactors[key];
      if (aVal && bVal.weighted_score !== aVal.weighted_score) {
        changedFactors[key] = {
          before_score: bVal.weighted_score,
          after_score: aVal.weighted_score,
          delta: Math.round((aVal.weighted_score - bVal.weighted_score) * 10) / 10
        };
      }
    }

    const beforeCategory = before.risk_category || categorizeRiskScore(before.risk_score);
    const afterCategory = after.risk_category || categorizeRiskScore(after.risk_score);

    const explanation = reduced
      ? `Verified response action successfully reduced asset risk prioritization score by ${Math.abs(scoreDelta)} points (${before.risk_score} [${beforeCategory.toUpperCase()}] -> ${after.risk_score} [${afterCategory.toUpperCase()}]). ` +
        `Underlying factor changes: ${Object.keys(changedFactors).join(', ') || 'remediated exposure'}. ` +
        `[Note: This reflects a validated reduction in attack exposure, not a guarantee of zero residual risk.]`
      : `Response action did not lower asset risk score (Score: ${before.risk_score} -> ${after.risk_score}). Underlying vulnerabilities or exposure factors remain active.`;

    return {
      asset_id: before.asset_id,
      asset_name: before.asset_name,
      initial_risk_score: before.risk_score,
      current_risk_score: after.risk_score,
      initial_risk_category: beforeCategory,
      current_risk_category: afterCategory,
      score_delta: scoreDelta,
      risk_reduced: reduced,
      risk_reduction_achieved: reduced,
      changed_factors: changedFactors,
      explanation,
      comparison_timestamp: new Date().toISOString()
    };
  }
}

module.exports = {
  SCORING_MODEL_VERSION,
  WEIGHTS,
  categorizeRiskScore,
  RiskEngine,
  compareRiskAssessments: (before, after) => new RiskEngine().compareRiskAssessments(before, after)
};
