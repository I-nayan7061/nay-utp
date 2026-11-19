/**
 * SENTIQ - Phase 6: Data Quality & Analytics Reliability Engine
 * File: engine/dataQualityEngine.js
 * 
 * Verifies data readiness, missing fields, timestamp sanity, deduplication,
 * and data provenance across real vs simulated records.
 */

'use strict';

class DataQualityEngine {
  constructor(db) {
    this.db = db;
  }

  /**
   * Run full data quality audit across security datasets
   */
  async runAudit() {
    const tableAudits = {};

    // 1. Audit Security Events
    tableAudits.security_events = this.auditTable('security_events', {
      requiredFields: ['id', 'timestamp', 'severity'],
      timestampField: 'timestamp'
    });

    // 2. Audit Security Alerts
    tableAudits.security_alerts = this.auditTable('security_alerts', {
      requiredFields: ['id', 'timestamp', 'title', 'severity'],
      timestampField: 'timestamp'
    });

    // 3. Audit Incidents
    tableAudits.incidents = this.auditTable('incidents', {
      requiredFields: ['id', 'title', 'severity', 'status', 'created_at'],
      timestampField: 'created_at'
    });

    // 4. Audit Early Warnings
    tableAudits.early_warnings = this.auditTable('early_warnings', {
      requiredFields: ['id', 'title', 'category', 'status', 'created_at'],
      timestampField: 'created_at'
    });

    // 5. Audit Predictive Forecasts
    tableAudits.predictive_forecasts = this.auditTable('predictive_forecasts', {
      requiredFields: ['id', 'category', 'target_entity', 'horizon', 'created_at'],
      timestampField: 'created_at'
    });

    // Provenance Summary
    const provenance = this.getProvenanceSummary();

    // Overall Data Reliability Score (0 - 100)
    let totalChecks = 0;
    let failedChecks = 0;

    for (const [table, audit] of Object.entries(tableAudits)) {
      totalChecks += 3;
      if (audit.missing_required_fields > 0) failedChecks++;
      if (audit.invalid_future_timestamps > 0) failedChecks++;
      if (audit.duplicate_ids > 0) failedChecks++;
    }

    const reliabilityScore = totalChecks > 0 ? Math.round(((totalChecks - failedChecks) / totalChecks) * 100) : 100;

    return {
      audit_timestamp: new Date().toISOString(),
      overall_reliability_score: reliabilityScore,
      data_provenance: provenance,
      table_audits: tableAudits,
      reliability_status: reliabilityScore >= 90 ? 'HEALTHY' : (reliabilityScore >= 70 ? 'WARNING' : 'DEGRADED'),
      notes: 'Provenance strictly separates real production events from demonstration/synthetic historical records.'
    };
  }

  /**
   * Audit an individual table for missing values, timestamps, and duplicates
   */
  auditTable(tableName, config) {
    const tableExists = this.db.prepare(`
      SELECT name FROM sqlite_master WHERE type='table' AND name=?
    `).get(tableName);

    if (!tableExists) {
      return { status: 'TABLE_NOT_FOUND', total_records: 0, missing_required_fields: 0, invalid_future_timestamps: 0, duplicate_ids: 0 };
    }

    const totalRecords = this.db.prepare(`SELECT COUNT(*) as count FROM ${tableName}`).get().count;
    if (totalRecords === 0) {
      return {
        total_records: 0,
        missing_required_fields: 0,
        invalid_future_timestamps: 0,
        duplicate_ids: 0,
        status: 'EMPTY'
      };
    }

    // Check missing required fields
    let missingCount = 0;
    const tableCols = this.db.prepare(`PRAGMA table_info(${tableName})`).all().map(c => c.name);

    for (const field of config.requiredFields) {
      if (tableCols.includes(field)) {
        const nullCheck = this.db.prepare(`
          SELECT COUNT(*) as count FROM ${tableName} WHERE ${field} IS NULL OR ${field} = ''
        `).get().count;
        missingCount += nullCheck;
      }
    }

    // Check future timestamps (more than 10 minutes in future)
    let futureCount = 0;
    if (config.timestampField && tableCols.includes(config.timestampField)) {
      try {
        futureCount = this.db.prepare(`
          SELECT COUNT(*) as count FROM ${tableName} 
          WHERE ${config.timestampField} > datetime('now', '+10 minutes')
        `).get().count;
      } catch (_) {}
    }

    // Check duplicate primary keys or IDs
    let duplicateIds = 0;
    if (tableCols.includes('id')) {
      duplicateIds = this.db.prepare(`
        SELECT COUNT(*) as count FROM (
          SELECT id, COUNT(*) as c FROM ${tableName} GROUP BY id HAVING c > 1
        )
      `).get().count;
    }

    return {
      total_records: totalRecords,
      missing_required_fields: missingCount,
      invalid_future_timestamps: futureCount,
      duplicate_ids: duplicateIds,
      status: (missingCount === 0 && futureCount === 0 && duplicateIds === 0) ? 'VALID' : 'ISSUES_DETECTED'
    };
  }

  /**
   * Summarize provenance (real vs simulated) across all relevant tables
   */
  getProvenanceSummary() {
    const summary = {};
    const tables = ['security_events', 'security_alerts', 'incidents', 'early_warnings', 'predictive_forecasts', 'security_recommendations'];

    for (const tbl of tables) {
      const exists = this.db.prepare(`
        SELECT name FROM sqlite_master WHERE type='table' AND name=?
      `).get(tbl);

      if (exists) {
        const cols = this.db.prepare(`PRAGMA table_info(${tbl})`).all().map(c => c.name);
        const total = this.db.prepare(`SELECT COUNT(*) as c FROM ${tbl}`).get().c;

        let simulated = 0;
        let operational = total;

        if (cols.includes('is_simulated')) {
          simulated = this.db.prepare(`SELECT COUNT(*) as c FROM ${tbl} WHERE is_simulated = 1`).get().c;
          operational = total - simulated;
        }

        summary[tbl] = {
          total: total || 0,
          operational: operational || 0,
          simulated: simulated || 0,
          simulated_pct: total > 0 ? Number(((simulated / total) * 100).toFixed(1)) : 0
        };
      }
    }

    // Freshness: latest operational event
    let latestEvent = null;
    try {
      latestEvent = this.db.prepare(`
        SELECT timestamp FROM security_events WHERE is_simulated = 0 OR is_simulated IS NULL ORDER BY timestamp DESC LIMIT 1
      `).get();
    } catch (_) {}

    return {
      tables: summary,
      latest_operational_event: latestEvent ? latestEvent.timestamp : null,
      data_sources: ['live_ingestion', 'demonstration_dataset', 'simulated_adversary']
    };
  }
}

module.exports = { DataQualityEngine };
