/**
 * engine/index.js — SENTIQ Operational Cybersecurity Detection & Correlation Engine
 * 
 * Unified export point for:
 * - normalizer (Event normalization, validation, and deduplication)
 * - detectionEngine (AST rule condition evaluation, sliding windows, threshold checks)
 * - alertManager (Alert creation, suppression cooldown, lifecycle states, queries)
 * - correlationEngine (Multi-factor correlation, incident escalation policy)
 * - explainability (Deterministic SOC explanations and playbook recommendations)
 */

'use strict';

const normalizer = require('./normalizer');
const detectionEngine = require('./detectionEngine');
const alertManager = require('./alertManager');
const correlationEngine = require('./correlationEngine');
const explainability = require('./explainability');
const threatEnricher = require('./threatEnricher');
const stixParser = require('./stixParser');
const mitreAttack = require('./mitreAttack');
const vulnManager = require('./vulnManager');
const riskEngine = require('./riskEngine');
const relationshipEngine = require('./relationshipEngine');
const decisionEngine = require('./decisionEngine');
const responseLibrary = require('./responseLibrary');
const soarExecutionEngine = require('./soarExecutionEngine');
const verificationEngine = require('./verificationEngine');
const playbookEngine = require('./playbookEngine');
const remediationManager = require('./remediationManager');
const { ThreatAnticipationEngine } = require('./threatAnticipationEngine');
const { HistoricalAnalyticsEngine } = require('./historicalAnalyticsEngine');
const { AttackPathEngine } = require('./attackPathEngine');
const { PredictiveAnalyticsEngine } = require('./predictiveAnalyticsEngine');
const { ContinuousLearningEngine } = require('./continuousLearningEngine');
const { ProactiveRecommendationEngine } = require('./proactiveRecommendationEngine');
const { DataQualityEngine } = require('./dataQualityEngine');
const { LifecycleOrchestrator } = require('./lifecycleOrchestrator');
const { DecisionOrchestrationEngine } = require('./decisionOrchestrationEngine');
const { UnifiedDashboardEngine } = require('./unifiedDashboardEngine');
const { ScenarioWorkflowRunner } = require('./scenarioWorkflowRunner');
const { DataConsistencyEngine } = require('./dataConsistencyEngine');
const { PerformanceOptimizationEngine } = require('./performanceOptimizationEngine');
const { SystemHealthManager } = require('./systemHealthManager');
const { ReportingEngine } = require('./reportingEngine');

/**
 * High-level orchestration pipeline for ingesting security events:
 * 1. Validate & Normalize
 * 2. Deduplicate
 * 3. Store in security_events SQLite table
 * 4. Run AST detection rules
 * 5. Generate / dedupe alerts
 * 6. Correlate alerts into correlation groups
 * 7. Apply automatic incident creation policy
 * 
 * @param {object|Array} rawEvents - Raw event or array of events
 * @param {object} db - SQLite database instance
 * @param {Function} [broadcastFn] - SSE broadcast callback
 * @returns {object} Pipeline execution summary
 */
function processEventPipeline(rawEvents, db, broadcastFn = null) {
  const validation = normalizer.validateEventBatch(rawEvents);
  if (!validation.valid) {
    return { success: false, error: validation.error, status: 400 };
  }

  const events = validation.events;
  const processedEvents = [];
  const triggeredAlerts = [];
  const correlatedGroups = [];
  const createdIncidents = [];

  const insertEventStmt = db.prepare(`
    INSERT OR REPLACE INTO security_events (
      id, timestamp, source, event_type, category, severity,
      source_ip, dest_ip, source_port, dest_port, protocol,
      username, hostname, asset_id, event_description, raw_payload,
      normalized_payload, tags, dedup_hash, matched_ioc_id, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  for (const raw of events) {
    // 1. Normalize
    const normalized = normalizer.normalizeEvent(raw, db);

    // 2. Check Deduplication
    const isDup = normalizer.isDuplicate(normalized.dedup_hash, db, 5);
    if (!isDup) {
      // 3. Persist Event
      insertEventStmt.run(
        normalized.id,
        normalized.timestamp,
        normalized.source,
        normalized.event_type,
        normalized.category,
        normalized.severity,
        normalized.source_ip,
        normalized.dest_ip,
        normalized.source_port,
        normalized.dest_port,
        normalized.protocol,
        normalized.username,
        normalized.hostname,
        normalized.asset_id,
        normalized.event_description,
        normalized.raw_payload,
        normalized.normalized_payload,
        normalized.tags,
        normalized.dedup_hash,
        normalized.matched_ioc_id,
        normalized.created_at
      );

      processedEvents.push(normalized);

      // Broadcast event via SSE
      if (broadcastFn) {
        broadcastFn('telemetry', normalized);
      }

      // 4. Run Detection Engine
      const detectionMatches = detectionEngine.evaluateAllRules(normalized, db);

      for (const match of detectionMatches) {
        // 5. Generate Alert (with 5-minute cooldown deduplication)
        const alert = alertManager.createOrDedupeAlert({
          rule: match.rule,
          matchedEvents: match.matchedEvents,
          entity: match.entity,
          db
        });

        if (alert) {
          triggeredAlerts.push(alert);
          if (broadcastFn) {
            broadcastFn('detection.alert.created', alert);
          }

          // 6. Correlate Alert
          const correlationGroup = correlationEngine.correlateAlert({
            alert,
            event: normalized,
            db
          });

          if (correlationGroup) {
            correlatedGroups.push(correlationGroup);

            // 7. Evaluate Automatic Incident Creation Policy
            const policyResult = correlationEngine.evaluateIncidentPolicy({
              alert,
              correlationGroup,
              db
            });

            if (policyResult.incidentCreated && policyResult.incident) {
              createdIncidents.push(policyResult.incident);
              if (broadcastFn) {
                broadcastFn('incident.created', policyResult.incident);
              }
            }
          }
        }
      }
    } else {
      // Event deduplicated
      processedEvents.push({ ...normalized, isDuplicate: true });
    }
  }

  return {
    success: true,
    count: processedEvents.length,
    events: processedEvents,
    alertsCount: triggeredAlerts.length,
    alerts: triggeredAlerts,
    correlationGroupsCount: correlatedGroups.length,
    incidentsCount: createdIncidents.length,
    triggeredIncidents: createdIncidents
  };
}

module.exports = {
  normalizer,
  detectionEngine,
  alertManager,
  correlationEngine,
  explainability,
  threatEnricher,
  stixParser,
  mitreAttack,
  vulnManager,
  riskEngine,
  relationshipEngine,
  decisionEngine,
  responseLibrary,
  soarExecutionEngine,
  verificationEngine,
  playbookEngine,
  remediationManager,
  ThreatAnticipationEngine,
  HistoricalAnalyticsEngine,
  AttackPathEngine,
  PredictiveAnalyticsEngine,
  ContinuousLearningEngine,
  ProactiveRecommendationEngine,
  DataQualityEngine,
  LifecycleOrchestrator,
  DecisionOrchestrationEngine,
  UnifiedDashboardEngine,
  ScenarioWorkflowRunner,
  DataConsistencyEngine,
  PerformanceOptimizationEngine,
  SystemHealthManager,
  ReportingEngine,
  processEventPipeline
};
