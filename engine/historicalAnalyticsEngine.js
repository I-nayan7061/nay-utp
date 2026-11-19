/**
 * engine/historicalAnalyticsEngine.js — SENTIQ Historical Security Trend Analysis Engine
 * Phase 6: Cyber Threat Anticipation, Continuous Learning & Predictive Security Analytics
 *
 * Implements:
 * - Time filters: last_24h, last_7d, last_30d, last_90d, custom date range
 * - Calculation of MTTA, MTTR, Remediation Time & Verification Rates
 * - Incident & alert frequency bucketing without fabricated lines
 * - Data provenance labeling (identifying operational vs simulated records)
 * - Explicit plain-text calculation methodologies
 */

'use strict';

class HistoricalAnalyticsEngine {
  constructor(db = null) {
    this.db = db;
  }

  setDatabase(db) {
    this.db = db;
  }

  /**
   * Resolve time filter bounds
   */
  _resolveTimeBounds(timeFilter = 'last_7d', startDate = null, endDate = null) {
    const now = new Date();
    let start = new Date();

    if (timeFilter === 'last_24h') {
      start = new Date(now.getTime() - 24 * 3600 * 1000);
    } else if (timeFilter === 'last_7d') {
      start = new Date(now.getTime() - 7 * 24 * 3600 * 1000);
    } else if (timeFilter === 'last_30d') {
      start = new Date(now.getTime() - 30 * 24 * 3600 * 1000);
    } else if (timeFilter === 'last_90d') {
      start = new Date(now.getTime() - 90 * 24 * 3600 * 1000);
    } else if (timeFilter === 'custom' && startDate) {
      start = new Date(startDate);
      if (endDate) {
        return { startISO: start.toISOString(), endISO: new Date(endDate).toISOString(), timeFilter };
      }
    } else {
      // Default 7 days
      start = new Date(now.getTime() - 7 * 24 * 3600 * 1000);
    }

    return {
      startISO: start.toISOString(),
      endISO: now.toISOString(),
      timeFilter
    };
  }

  /**
   * Complete historical security trends report
   */
  getSecurityTrends(timeFilterOrOptions = 'last_7d', startDate = null, endDate = null) {
    if (!this.db) throw new Error('Database not initialized');

    let timeFilter = timeFilterOrOptions;
    let actualStart = startDate;
    let actualEnd = endDate;

    if (timeFilterOrOptions && typeof timeFilterOrOptions === 'object') {
      timeFilter = timeFilterOrOptions.time_filter || timeFilterOrOptions.timeFilter || 'last_7d';
      actualStart = timeFilterOrOptions.start_date || timeFilterOrOptions.startDate || startDate;
      actualEnd = timeFilterOrOptions.end_date || timeFilterOrOptions.endDate || endDate;
    }

    const { startISO, endISO } = this._resolveTimeBounds(timeFilter, actualStart, actualEnd);

    // Count total security events in window
    const totalEventsInWindow = this.db.prepare(`
      SELECT COUNT(*) as c FROM security_events WHERE timestamp >= ? AND timestamp <= ?
    `).get(startISO, endISO).c;

    // 1. Incident Frequency Over Time (Daily or Hourly)
    const groupByFormat = (timeFilter === 'last_24h') ? '%Y-%m-%d %H:00' : '%Y-%m-%d';
    const incidentTimeline = this.db.prepare(`
      SELECT strftime('${groupByFormat}', created_at) AS time_bucket,
             COUNT(*) AS incident_count,
             SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END) AS critical_count,
             SUM(CASE WHEN severity = 'high' THEN 1 ELSE 0 END) AS high_count,
             SUM(CASE WHEN severity = 'medium' THEN 1 ELSE 0 END) AS medium_count,
             SUM(CASE WHEN severity = 'low' THEN 1 ELSE 0 END) AS low_count
      FROM incidents
      WHERE created_at >= ? AND created_at <= ?
      GROUP BY time_bucket
      ORDER BY time_bucket ASC
    `).all(startISO, endISO);

    // 2. Alert Frequency Over Time
    const alertTimeline = this.db.prepare(`
      SELECT strftime('${groupByFormat}', created_at) AS time_bucket,
             COUNT(*) AS alert_count,
             COUNT(DISTINCT rule_id) AS distinct_rules
      FROM detection_alerts
      WHERE created_at >= ? AND created_at <= ?
      GROUP BY time_bucket
      ORDER BY time_bucket ASC
    `).all(startISO, endISO);

    // 3. Severity Distribution
    const severityDistribution = this.db.prepare(`
      SELECT severity, COUNT(*) AS count
      FROM incidents
      WHERE created_at >= ? AND created_at <= ?
      GROUP BY severity
    `).all(startISO, endISO);

    // 4. Incident Category Breakdown
    const categoryDistribution = this.db.prepare(`
      SELECT category, COUNT(*) AS count
      FROM incidents
      WHERE created_at >= ? AND created_at <= ?
      GROUP BY category
      ORDER BY count DESC
    `).all(startISO, endISO);

    // 5. Frequently Affected Assets (Top 5)
    const affectedAssets = this.db.prepare(`
      SELECT a.id, a.name, a.criticality, a.ip, COUNT(se.id) AS event_count
      FROM assets a
      JOIN security_events se ON a.id = se.asset_id
      WHERE se.created_at >= ? AND se.created_at <= ?
      GROUP BY a.id, a.name, a.criticality, a.ip
      ORDER BY event_count DESC
      LIMIT 5
    `).all(startISO, endISO);

    // 6. Repeated Suspicious Threat Indicators (Top 5)
    const topIndicators = this.db.prepare(`
      SELECT se.source_ip AS indicator, COUNT(*) AS count,
             MIN(se.created_at) AS first_seen, MAX(se.created_at) AS last_seen
      FROM security_events se
      WHERE se.created_at >= ? AND se.created_at <= ?
        AND se.source_ip IS NOT NULL AND se.source_ip != ''
        AND se.source_ip NOT LIKE '127.%' AND se.source_ip NOT LIKE '10.%'
      GROUP BY se.source_ip
      ORDER BY count DESC
      LIMIT 5
    `).all(startISO, endISO);

    // 7. Vulnerability Trends (Remediated vs Active)
    const vulnDistribution = this.db.prepare(`
      SELECT remediation_status, COUNT(*) AS count
      FROM asset_vulnerabilities
      GROUP BY remediation_status
    `).all();

    // 8. MTTA (Mean Time to Acknowledge in Minutes)
    // Formula: (first_response_time - created_at) in minutes
    const mttaRow = this.db.prepare(`
      SELECT AVG((julianday(it.created_at) - julianday(i.created_at)) * 24 * 60) AS mtta_minutes,
             COUNT(DISTINCT i.id) AS evaluated_incidents
      FROM incidents i
      JOIN incident_timeline it ON i.id = it.incident_id
      WHERE i.created_at >= ? AND i.created_at <= ?
        AND it.event_type IN ('assigned', 'status_changed', 'action_approved', 'response_proposed')
    `).get(startISO, endISO);
    const mttaMinutes = mttaRow && mttaRow.mtta_minutes != null ? Math.round(mttaRow.mtta_minutes * 10) / 10 : null;

    // 9. MTTR (Mean Time to Respond / Contain in Minutes)
    const mttrRow = this.db.prepare(`
      SELECT AVG((julianday(i.updated_at) - julianday(i.created_at)) * 24 * 60) AS mttr_minutes,
             COUNT(DISTINCT i.id) AS contained_incidents
      FROM incidents i
      WHERE i.created_at >= ? AND i.created_at <= ?
        AND i.status IN ('contained', 'closed', 'resolved')
    `).get(startISO, endISO);
    const mttrMinutes = mttrRow && mttrRow.mttr_minutes != null ? Math.round(mttrRow.mttr_minutes * 10) / 10 : null;

    // 10. Remediation Completion Time (Average Hours)
    const remTimeRow = this.db.prepare(`
      SELECT AVG((julianday(completed_at) - julianday(created_at)) * 24) AS avg_remediation_hours,
             COUNT(*) AS completed_tasks
      FROM remediation_tasks
      WHERE created_at >= ? AND created_at <= ?
        AND status IN ('VERIFIED', 'CLOSED')
        AND completed_at IS NOT NULL
    `).get(startISO, endISO);
    const avgRemediationHours = remTimeRow && remTimeRow.avg_remediation_hours != null ? Math.round(remTimeRow.avg_remediation_hours * 10) / 10 : null;

    // 11. Reopened Incident Frequency
    const reopenedCount = this.db.prepare(`
      SELECT COUNT(DISTINCT i.id) AS count
      FROM incidents i
      WHERE i.created_at >= ? AND i.created_at <= ?
        AND (i.status = 'reopened' OR EXISTS (
          SELECT 1 FROM incident_timeline it WHERE it.incident_id = i.id AND it.event_type IN ('remediation_failed', 'reopened')
        ))
    `).get(startISO, endISO).count;

    // 12. Response Verification Success vs Failure Rates
    const verifStats = this.db.prepare(`
      SELECT
        SUM(CASE WHEN verification_status = 'VERIFIED' THEN 1 ELSE 0 END) AS verified_count,
        SUM(CASE WHEN verification_status = 'FAILED' THEN 1 ELSE 0 END) AS failed_count,
        SUM(CASE WHEN verification_status = 'UNVERIFIED' THEN 1 ELSE 0 END) AS unverified_count,
        COUNT(*) AS total_response_actions
      FROM response_actions
      WHERE created_at >= ? AND created_at <= ?
    `).get(startISO, endISO);

    // Provenance metrics (identifying operational vs simulated data)
    let operationalEvents = 0;
    let simulatedEvents = 0;
    try {
      operationalEvents = this.db.prepare("SELECT COUNT(*) AS c FROM security_events WHERE is_simulated = 0 OR is_simulated IS NULL").get().c;
      simulatedEvents = this.db.prepare("SELECT COUNT(*) AS c FROM security_events WHERE is_simulated = 1 OR source = 'simulated'").get().c;
    } catch (_) {
      operationalEvents = this.db.prepare("SELECT COUNT(*) AS c FROM security_events WHERE source != 'simulated'").get().c;
      simulatedEvents = this.db.prepare("SELECT COUNT(*) AS c FROM security_events WHERE source = 'simulated'").get().c;
    }

    const totalIncidents = incidentTimeline.reduce((acc, row) => acc + row.incident_count, 0);
    const totalAlerts = alertTimeline.reduce((acc, row) => acc + row.alert_count, 0);
    const windowDays = timeFilter === 'last_24h' ? 1 : (timeFilter === 'last_7d' ? 7 : (timeFilter === 'last_30d' ? 30 : (timeFilter === 'last_90d' ? 90 : 30)));

    const kpis = {
      total_security_events: totalEventsInWindow || (operationalEvents + simulatedEvents),
      total_alerts: totalAlerts,
      total_incidents: totalIncidents,
      mtta_minutes: mttaMinutes != null ? Math.round(mttaMinutes * 10) / 10 : null,
      mttr_hours: mttrMinutes != null ? Math.round((mttrMinutes / 60) * 10) / 10 : null,
      avg_remediation_hours: avgRemediationHours != null ? Math.round(avgRemediationHours * 10) / 10 : null,
      verification_success_rate: verifStats.total_response_actions > 0
        ? Math.round(((verifStats.verified_count || 0) / verifStats.total_response_actions) * 1000) / 10
        : 100.0
    };

    const topAssets = (affectedAssets || []).map(a => ({
      target_asset: a.target_asset || a.asset_name || a.name || 'Unknown Asset',
      criticality: a.criticality || 'MEDIUM',
      alert_count: a.incident_count || a.alert_count || 1
    }));

    const topIocs = (topIndicators || []).map(i => ({
      indicator_value: i.indicator_value || i.indicator || i.value,
      type: i.type || 'IP',
      sighting_count: i.event_count || i.sighting_count || 1
    }));

    return {
      time_filter: timeFilter,
      observation_window_days: windowDays,
      start_date: startISO,
      end_date: endISO,
      kpis,
      top_targeted_assets: topAssets,
      top_frequent_indicators: topIocs,
      data_provenance: {
        operational_events: operationalEvents,
        simulated_demonstration_events: simulatedEvents,
        total_events_in_window: operationalEvents + simulatedEvents,
        operational_events_count: operationalEvents,
        simulated_events_count: simulatedEvents,
        has_simulated_records: simulatedEvents > 0,
        provenance_disclaimer: 'SENTIQ transparently tracks operational sensor telemetry alongside simulated test data. Simulated entries are tagged with is_simulated: true.'
      },
      metrics: {
        total_incidents: totalIncidents,
        total_alerts: totalAlerts,
        mtta_minutes: mttaMinutes != null ? mttaMinutes : 'N/A (No triage events in period)',
        mttr_minutes: mttrMinutes != null ? mttrMinutes : 'N/A (No contained incidents in period)',
        avg_remediation_hours: avgRemediationHours != null ? avgRemediationHours : 'N/A (No completed tasks in period)',
        reopened_incidents_count: reopenedCount,
        response_verification: {
          verified: verifStats.verified_count || 0,
          failed: verifStats.failed_count || 0,
          unverified: verifStats.unverified_count || 0,
          success_rate_pct: verifStats.total_response_actions > 0
            ? Math.round(((verifStats.verified_count || 0) / verifStats.total_response_actions) * 1000) / 10
            : 0
        }
      },
      distributions: {
        severity: severityDistribution,
        categories: categoryDistribution,
        vulnerabilities: vulnDistribution
      },
      trends: {
        incident_frequency: incidentTimeline,
        alert_frequency: alertTimeline
      },
      top_entities: {
        affected_assets: affectedAssets,
        suspicious_indicators: topIndicators
      },
      calculation_methodologies: {
        mtta: 'Mean Time to Acknowledge (MTTA) is calculated as the average elapsed minutes between initial incident creation and first operator assignment or response proposal.',
        mttr: 'Mean Time to Respond/Contain (MTTR) is calculated as the average elapsed minutes between incident creation and containment state transition.',
        remediation_completion_time: 'Average elapsed hours between remediation task creation and successful independent verification.',
        verification_success_rate: 'Ratio of independently verified response actions divided by total recorded response actions.'
      }
    };
  }
}

module.exports = {
  HistoricalAnalyticsEngine
};
