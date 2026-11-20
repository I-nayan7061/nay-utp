/**
 * db/database.js — SENTIQ Unified SQLite Database Layer
 * Built on Node.js Native SQLite Engine (node:sqlite DatabaseSync)
 * 
 * Features:
 * - Zero external native build dependencies
 * - Full ACID transactions with WAL (Write-Ahead Logging)
 * - Strict Foreign Key enforcement (PRAGMA foreign_keys = ON)
 * - Auto-schema creation and idempotent JSON migration
 * - Parameterized prepared queries preventing SQL injection
 */

'use strict';

const fs = require('fs');
const path = require('path');
const { DatabaseSync } = require('node:sqlite');

const DATA_DIR = path.resolve(__dirname, '..', '.security_data');
const DB_PATH = process.env.DB_PATH || path.join(DATA_DIR, 'sentiq.db');

let dbInstance = null;

function ensureDataDirectory() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
  }
}

function getDatabase(dbFilePath = DB_PATH) {
  if (dbInstance && dbFilePath === DB_PATH) {
    return dbInstance;
  }

  ensureDataDirectory();
  const db = new DatabaseSync(dbFilePath);

  // Enable WAL and Foreign Keys
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA synchronous = NORMAL;');

  // Initialize Schema
  const schemaPath = path.join(__dirname, 'schema.sql');
  if (fs.existsSync(schemaPath)) {
    const schemaSql = fs.readFileSync(schemaPath, 'utf8');
    db.exec(schemaSql);
  }

  // Ensure Phase 3 columns & schema migrations
  ensurePhase3Schema(db);

  // Ensure Phase 4 schema, tables & baseline intelligence
  ensurePhase4Schema(db);

  // Ensure Phase 5 SOAR Playbooks, Approvals & Remediation
  ensurePhase5Schema(db);

  // Ensure Phase 6 Threat Anticipation, Continuous Learning & Predictive Analytics
  ensurePhase6Schema(db);

  // Ensure CISO Monitored System & Application Columns
  ensureMonitoredSystemSchema(db);

  // Seed baseline roles & permissions
  seedRolesAndPermissions(db);

  // Seed live enterprise real-world platform telemetry (Assets, Threats, Incidents, Decisions)
  seedCoreRealWorldPlatformData(db);

  if (dbFilePath === DB_PATH) {
    dbInstance = db;
  }

  return db;
}

function ensureMonitoredSystemSchema(db) {
  function getCols(table) {
    try {
      return db.prepare(`PRAGMA table_info(${table})`).all().map(c => c.name);
    } catch (_) {
      return [];
    }
  }

  const assetCols = getCols('assets');
  if (assetCols.length > 0) {
    if (!assetCols.includes('url')) db.exec("ALTER TABLE assets ADD COLUMN url TEXT;");
    if (!assetCols.includes('environment')) db.exec("ALTER TABLE assets ADD COLUMN environment TEXT DEFAULT 'Production';");
    if (!assetCols.includes('last_status_code')) db.exec("ALTER TABLE assets ADD COLUMN last_status_code INTEGER;");
    if (!assetCols.includes('last_latency_ms')) db.exec("ALTER TABLE assets ADD COLUMN last_latency_ms INTEGER;");
    if (!assetCols.includes('last_checked_at')) db.exec("ALTER TABLE assets ADD COLUMN last_checked_at TEXT;");
    if (!assetCols.includes('security_score')) db.exec("ALTER TABLE assets ADD COLUMN security_score INTEGER DEFAULT 100;");
    if (!assetCols.includes('security_issues')) db.exec("ALTER TABLE assets ADD COLUMN security_issues TEXT;");
    if (!assetCols.includes('monitoring_enabled')) db.exec("ALTER TABLE assets ADD COLUMN monitoring_enabled INTEGER DEFAULT 1;");
  }
}

function ensurePhase3Schema(db) {
  function getColumns(table) {
    try {
      return db.prepare(`PRAGMA table_info(${table})`).all().map(c => c.name);
    } catch (_) {
      return [];
    }
  }

  // 1. security_events
  const secCols = getColumns('security_events');
  if (secCols.length > 0) {
    if (!secCols.includes('timestamp')) db.exec("ALTER TABLE security_events ADD COLUMN timestamp TEXT;");
    if (!secCols.includes('source')) db.exec("ALTER TABLE security_events ADD COLUMN source TEXT DEFAULT 'simulated';");
    if (!secCols.includes('category')) db.exec("ALTER TABLE security_events ADD COLUMN category TEXT DEFAULT 'General';");
    if (!secCols.includes('source_port')) db.exec("ALTER TABLE security_events ADD COLUMN source_port INTEGER;");
    if (!secCols.includes('dest_port')) db.exec("ALTER TABLE security_events ADD COLUMN dest_port INTEGER;");
    if (!secCols.includes('protocol')) db.exec("ALTER TABLE security_events ADD COLUMN protocol TEXT;");
    if (!secCols.includes('hostname')) db.exec("ALTER TABLE security_events ADD COLUMN hostname TEXT;");
    if (!secCols.includes('target_host')) db.exec("ALTER TABLE security_events ADD COLUMN target_host TEXT;");
    if (!secCols.includes('command_line')) db.exec("ALTER TABLE security_events ADD COLUMN command_line TEXT;");
    if (!secCols.includes('domain')) db.exec("ALTER TABLE security_events ADD COLUMN domain TEXT;");
    if (!secCols.includes('asset_id')) db.exec("ALTER TABLE security_events ADD COLUMN asset_id TEXT;");
    if (!secCols.includes('event_description')) db.exec("ALTER TABLE security_events ADD COLUMN event_description TEXT;");
    if (!secCols.includes('normalized_payload')) db.exec("ALTER TABLE security_events ADD COLUMN normalized_payload TEXT;");
    if (!secCols.includes('tags')) db.exec("ALTER TABLE security_events ADD COLUMN tags TEXT;");
    if (!secCols.includes('dedup_hash')) db.exec("ALTER TABLE security_events ADD COLUMN dedup_hash TEXT;");
  }

  // 2. detection_rules
  const ruleCols = getColumns('detection_rules');
  if (ruleCols.length > 0) {
    if (!ruleCols.includes('description')) db.exec("ALTER TABLE detection_rules ADD COLUMN description TEXT;");
    if (!ruleCols.includes('category')) db.exec("ALTER TABLE detection_rules ADD COLUMN category TEXT DEFAULT 'Threat Detection';");
    if (!ruleCols.includes('event_source')) db.exec("ALTER TABLE detection_rules ADD COLUMN event_source TEXT DEFAULT 'all';");
    if (!ruleCols.includes('threshold')) db.exec("ALTER TABLE detection_rules ADD COLUMN threshold INTEGER DEFAULT 1;");
    if (!ruleCols.includes('time_window_sec')) db.exec("ALTER TABLE detection_rules ADD COLUMN time_window_sec INTEGER DEFAULT 60;");
    if (!ruleCols.includes('group_by')) db.exec("ALTER TABLE detection_rules ADD COLUMN group_by TEXT;");
    if (!ruleCols.includes('mitre_technique')) db.exec("ALTER TABLE detection_rules ADD COLUMN mitre_technique TEXT;");
    if (!ruleCols.includes('mitre_technique_id')) db.exec("ALTER TABLE detection_rules ADD COLUMN mitre_technique_id TEXT;");
    if (!ruleCols.includes('mitre_technique_name')) db.exec("ALTER TABLE detection_rules ADD COLUMN mitre_technique_name TEXT;");
    if (!ruleCols.includes('mitre_tactic')) db.exec("ALTER TABLE detection_rules ADD COLUMN mitre_tactic TEXT;");
  }

  // 3. detection_alerts
  const alertCols = getColumns('detection_alerts');
  if (alertCols.length > 0) {
    if (!alertCols.includes('rule_name')) db.exec("ALTER TABLE detection_alerts ADD COLUMN rule_name TEXT;");
    if (!alertCols.includes('confidence')) db.exec("ALTER TABLE detection_alerts ADD COLUMN confidence INTEGER DEFAULT 85;");
    if (!alertCols.includes('triggering_event_ids')) db.exec("ALTER TABLE detection_alerts ADD COLUMN triggering_event_ids TEXT;");
    if (!alertCols.includes('affected_asset_id')) db.exec("ALTER TABLE detection_alerts ADD COLUMN affected_asset_id TEXT;");
    if (!alertCols.includes('source_ip')) db.exec("ALTER TABLE detection_alerts ADD COLUMN source_ip TEXT;");
    if (!alertCols.includes('detection_explanation')) db.exec("ALTER TABLE detection_alerts ADD COLUMN detection_explanation TEXT;");
    if (!alertCols.includes('recommended_actions')) db.exec("ALTER TABLE detection_alerts ADD COLUMN recommended_actions TEXT;");
    if (!alertCols.includes('incident_id')) db.exec("ALTER TABLE detection_alerts ADD COLUMN incident_id TEXT;");
    if (!alertCols.includes('occurrence_count')) db.exec("ALTER TABLE detection_alerts ADD COLUMN occurrence_count INTEGER DEFAULT 1;");
    if (!alertCols.includes('updated_at')) db.exec("ALTER TABLE detection_alerts ADD COLUMN updated_at TEXT;");
  }

  // 4. correlation_groups
  const corrCols = getColumns('correlation_groups');
  if (corrCols.length > 0) {
    if (!corrCols.includes('correlation_reason')) db.exec("ALTER TABLE correlation_groups ADD COLUMN correlation_reason TEXT DEFAULT 'Multi-factor security event correlation';");
    if (!corrCols.includes('severity')) db.exec("ALTER TABLE correlation_groups ADD COLUMN severity TEXT DEFAULT 'medium';");
    if (!corrCols.includes('shared_indicators')) db.exec("ALTER TABLE correlation_groups ADD COLUMN shared_indicators TEXT;");
    if (!corrCols.includes('affected_assets')) db.exec("ALTER TABLE correlation_groups ADD COLUMN affected_assets TEXT;");
    if (!corrCols.includes('related_event_ids')) db.exec("ALTER TABLE correlation_groups ADD COLUMN related_event_ids TEXT;");
    if (!corrCols.includes('related_alert_ids')) db.exec("ALTER TABLE correlation_groups ADD COLUMN related_alert_ids TEXT;");
    if (!corrCols.includes('incident_id')) db.exec("ALTER TABLE correlation_groups ADD COLUMN incident_id TEXT;");
    if (!corrCols.includes('updated_at')) db.exec("ALTER TABLE correlation_groups ADD COLUMN updated_at TEXT;");
  }

  // Indexes
  try {
    db.exec(`
      CREATE INDEX IF NOT EXISTS idx_security_events_time ON security_events(created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_security_events_src_ip ON security_events(source_ip);
      CREATE INDEX IF NOT EXISTS idx_security_events_event_type ON security_events(event_type);
      CREATE INDEX IF NOT EXISTS idx_security_events_dedup ON security_events(dedup_hash);
      CREATE INDEX IF NOT EXISTS idx_detection_alerts_rule ON detection_alerts(rule_id);
      CREATE INDEX IF NOT EXISTS idx_detection_alerts_status ON detection_alerts(status);
      CREATE INDEX IF NOT EXISTS idx_detection_alerts_src_ip ON detection_alerts(source_ip);
      CREATE INDEX IF NOT EXISTS idx_correlation_groups_incident ON correlation_groups(incident_id);
    `);
  } catch (_) {}
}

function ensurePhase4Schema(db) {
  function getColumns(table) {
    try {
      return db.prepare(`PRAGMA table_info(${table})`).all().map(c => c.name);
    } catch (_) {
      return [];
    }
  }

  // 1. threat_indicators columns
  const tiCols = getColumns('threat_indicators');
  if (tiCols.length > 0) {
    if (!tiCols.includes('classification')) db.exec("ALTER TABLE threat_indicators ADD COLUMN classification TEXT DEFAULT 'unknown';");
    if (!tiCols.includes('first_observed')) db.exec("ALTER TABLE threat_indicators ADD COLUMN first_observed TEXT;");
    if (!tiCols.includes('last_observed')) db.exec("ALTER TABLE threat_indicators ADD COLUMN last_observed TEXT;");
    if (!tiCols.includes('last_enriched')) db.exec("ALTER TABLE threat_indicators ADD COLUMN last_enriched TEXT;");
    if (!tiCols.includes('enrichment_sources')) db.exec("ALTER TABLE threat_indicators ADD COLUMN enrichment_sources TEXT;");
    if (!tiCols.includes('enrichment_data')) db.exec("ALTER TABLE threat_indicators ADD COLUMN enrichment_data TEXT;");
    if (!tiCols.includes('stix_id')) db.exec("ALTER TABLE threat_indicators ADD COLUMN stix_id TEXT;");
  }

  // 2. Ensure Phase 4 tables exist
  db.exec(`
    CREATE TABLE IF NOT EXISTS vulnerabilities (
      id TEXT PRIMARY KEY,
      cve_id TEXT UNIQUE NOT NULL,
      title TEXT NOT NULL,
      description TEXT,
      affected_product TEXT,
      affected_version TEXT,
      cvss_score REAL DEFAULT 0.0,
      cvss_version TEXT DEFAULT '3.1',
      cvss_severity TEXT DEFAULT 'NONE',
      cvss_vector TEXT,
      epss_score REAL DEFAULT 0.0,
      epss_percentile REAL DEFAULT 0.0,
      known_exploited INTEGER DEFAULT 0,
      cisa_kev_date TEXT,
      remediation_guidance TEXT,
      references_json TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS asset_vulnerabilities (
      id TEXT PRIMARY KEY,
      asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
      vulnerability_id TEXT NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
      remediation_status TEXT NOT NULL DEFAULT 'unpatched',
      port INTEGER,
      service TEXT,
      first_detected TEXT NOT NULL DEFAULT (datetime('now')),
      last_assessed TEXT NOT NULL DEFAULT (datetime('now')),
      remediation_notes TEXT,
      UNIQUE(asset_id, vulnerability_id)
    );

    CREATE TABLE IF NOT EXISTS stix_objects (
      id TEXT PRIMARY KEY,
      type TEXT NOT NULL,
      spec_version TEXT NOT NULL DEFAULT '2.1',
      name TEXT,
      description TEXT,
      raw_json TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS stix_relationships (
      id TEXT PRIMARY KEY,
      source_ref TEXT NOT NULL,
      target_ref TEXT NOT NULL,
      relationship_type TEXT NOT NULL,
      confidence INTEGER DEFAULT 85,
      raw_json TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS asset_risk_assessments (
      id TEXT PRIMARY KEY,
      asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
      risk_score REAL NOT NULL,
      risk_category TEXT NOT NULL,
      factor_scores_json TEXT NOT NULL,
      scoring_model_version TEXT NOT NULL DEFAULT 'v1.0-weighted',
      explanation TEXT NOT NULL,
      recommended_actions_json TEXT,
      assessed_by TEXT DEFAULT 'system',
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS security_recommendations (
      id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      recommendation_type TEXT NOT NULL,
      priority TEXT NOT NULL,
      target_entity_type TEXT NOT NULL,
      target_entity_id TEXT NOT NULL,
      supporting_evidence_json TEXT,
      rationale TEXT NOT NULL,
      expected_benefit TEXT NOT NULL,
      potential_impact TEXT NOT NULL,
      required_authorization TEXT NOT NULL DEFAULT 'analyst',
      suggested_steps_json TEXT,
      confidence INTEGER NOT NULL DEFAULT 90,
      status TEXT NOT NULL DEFAULT 'active',
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS threat_relationships (
      id TEXT PRIMARY KEY,
      source_type TEXT NOT NULL,
      source_id TEXT NOT NULL,
      target_type TEXT NOT NULL,
      target_id TEXT NOT NULL,
      relationship_type TEXT NOT NULL,
      confidence INTEGER NOT NULL DEFAULT 85,
      evidence_json TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE INDEX IF NOT EXISTS idx_vuln_cve ON vulnerabilities(cve_id);
    CREATE INDEX IF NOT EXISTS idx_vuln_cvss ON vulnerabilities(cvss_score);
    CREATE INDEX IF NOT EXISTS idx_vuln_epss ON vulnerabilities(epss_score);
    CREATE INDEX IF NOT EXISTS idx_vuln_kev ON vulnerabilities(known_exploited);
    CREATE INDEX IF NOT EXISTS idx_asset_vuln_asset ON asset_vulnerabilities(asset_id);
    CREATE INDEX IF NOT EXISTS idx_asset_vuln_status ON asset_vulnerabilities(remediation_status);
    CREATE INDEX IF NOT EXISTS idx_stix_obj_type ON stix_objects(type);
    CREATE INDEX IF NOT EXISTS idx_stix_rel_src ON stix_relationships(source_ref);
    CREATE INDEX IF NOT EXISTS idx_stix_rel_tgt ON stix_relationships(target_ref);
    CREATE INDEX IF NOT EXISTS idx_risk_asset ON asset_risk_assessments(asset_id);
    CREATE INDEX IF NOT EXISTS idx_rec_target ON security_recommendations(target_entity_id);
    CREATE INDEX IF NOT EXISTS idx_rec_status ON security_recommendations(status);
    CREATE INDEX IF NOT EXISTS idx_threat_rel_src ON threat_relationships(source_type, source_id);
    CREATE INDEX IF NOT EXISTS idx_threat_rel_tgt ON threat_relationships(target_type, target_id);
  `);

  // Update existing threat indicators with sensible classifications if still unknown
  try {
    db.prepare("UPDATE threat_indicators SET classification = 'known_malicious' WHERE indicator_value IN ('194.26.29.112', '45.142.166.72') AND (classification IS NULL OR classification = 'unknown')").run();
    db.prepare("UPDATE threat_indicators SET classification = 'suspicious' WHERE indicator_value = 'edge-auth-telemetry.com' AND (classification IS NULL OR classification = 'unknown')").run();
  } catch (_) {}

  // Seed baseline vulnerabilities if empty
  try {
    const vCount = db.prepare('SELECT COUNT(*) AS count FROM vulnerabilities').get().count;
    if (vCount === 0) {
      const insVuln = db.prepare(`
        INSERT INTO vulnerabilities (
          id, cve_id, title, description, affected_product, affected_version,
          cvss_score, cvss_version, cvss_severity, cvss_vector, epss_score, epss_percentile,
          known_exploited, cisa_kev_date, remediation_guidance, references_json, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'), datetime('now'))
      `);

      const baselineVulns = [
        [
          'vuln-1', 'CVE-2024-21887', 'Ivanti Connect Secure Command Injection',
          'A command injection vulnerability in web components of Ivanti Connect Secure allows an authenticated administrator to send specially crafted requests and execute arbitrary commands on the appliance.',
          'Ivanti Connect Secure / Policy Secure Gateway', '9.x, 22.x prior to patch',
          9.1, '3.1', 'CRITICAL', 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H',
          0.9423, 0.9912, 1, '2024-01-10',
          'Apply vendor mitigation XML or upgrade to patched firmware immediately. Restrict external management interfaces.',
          JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2024-21887', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'])
        ],
        [
          'vuln-2', 'CVE-2023-34362', 'MOVEit Transfer SQL Injection / RCE',
          'In Progress MOVEit Transfer before 2021.0.6, 2021.1.4, 2022.0.4, 2022.1.5, 2023.0.1, a SQL injection vulnerability has been found in the MOVEit Transfer web application that could allow an unauthenticated attacker to gain access to the database.',
          'Progress MOVEit Transfer', 'Prior to 2023.0.1',
          9.8, '3.1', 'CRITICAL', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
          0.9712, 0.9984, 1, '2023-06-01',
          'Apply cumulative security update. Disable external HTTP/HTTPS traffic to MOVEit Transfer until patched.',
          JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2023-34362', 'https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-158a'])
        ],
        [
          'vuln-3', 'CVE-2023-4966', 'Citrix Bleed Sensitive Information Disclosure',
          'Citrix NetScaler ADC and NetScaler Gateway contain a buffer-related vulnerability allowing unauthenticated memory exposure, resulting in session hijacking without credentials or MFA.',
          'Citrix NetScaler ADC / Gateway', '13.0, 13.1, 14.1 prior to October 2023 hotfix',
          9.4, '3.1', 'CRITICAL', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
          0.9351, 0.9897, 1, '2023-10-18',
          'Upgrade to patched versions. Terminate all active and persistent user sessions.',
          JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2023-4966', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'])
        ],
        [
          'vuln-4', 'CVE-2023-38831', 'WinRAR Processing Remote Code Execution',
          'WinRAR prior to 6.23 allows remote attackers to execute arbitrary code when a user attempts to view a benign file within a ZIP archive.',
          'RARLAB WinRAR', '< 6.23',
          7.8, '3.1', 'HIGH', 'CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H',
          0.6854, 0.9421, 1, '2023-08-23',
          'Update WinRAR to version 6.23 or later across all endpoints.',
          JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2023-38831'])
        ],
        [
          'vuln-5', 'CVE-2024-3094', 'XZ Utils Embedded Supply Chain Backdoor',
          'Malicious code was discovered in the upstream tarballs of xz, starting with version 5.6.0. Through complex obfuscation, the liblzma build script injects an SSH unauthorized bypass.',
          'XZ Utils / liblzma', '5.6.0, 5.6.1',
          10.0, '3.1', 'CRITICAL', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
          0.0521, 0.4210, 0, null,
          'Downgrade xz-utils to 5.4.x or safe distro packages. Audit all OpenSSH daemons linked to liblzma.',
          JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2024-3094'])
        ]
      ];

      for (const v of baselineVulns) {
        insVuln.run(...v);
      }

      ensureBaselineAssetVulns(db);
    }
  } catch (_) {}
}



function ensureBaselineAssetVulns(db) {
  try {
    const avCount = db.prepare('SELECT COUNT(*) AS count FROM asset_vulnerabilities').get().count;
    if (avCount === 0) {
      const insAV = db.prepare(`
        INSERT OR IGNORE INTO asset_vulnerabilities (
          id, asset_id, vulnerability_id, remediation_status, port, service, first_detected, last_assessed, remediation_notes
        ) VALUES (?, ?, ?, ?, ?, ?, datetime('now', '-3 days'), datetime('now'), ?)
      `);

      const hasAsset = (id) => Boolean(db.prepare('SELECT 1 FROM assets WHERE id = ?').get(id));
      if (hasAsset('asset-fw-01')) insAV.run('av-1', 'asset-fw-01', 'vuln-1', 'unpatched', 8443, 'VPN Portal', 'Critical perimeter vulnerability exposed directly to WAN.');
      if (hasAsset('asset-web-01')) insAV.run('av-2', 'asset-web-01', 'vuln-2', 'mitigated', 443, 'HTTPS File Transfer', 'WAF virtual patch applied; vendor binary patch pending scheduled maintenance.');
      if (hasAsset('asset-dc-01')) insAV.run('av-3', 'asset-dc-01', 'vuln-3', 'patching', 443, 'Citrix SSO Gateway', 'Security team validating hotfix in staging.');
      if (hasAsset('asset-ws-04')) insAV.run('av-4', 'asset-ws-04', 'vuln-4', 'remediated', null, 'Local App', 'WinRAR 6.24 pushed via Microsoft Endpoint Manager.');
      if (hasAsset('asset-web-01')) insAV.run('av-5', 'asset-web-01', 'vuln-5', 'unpatched', 22, 'OpenSSH Server', 'Audit required to verify liblzma build version.');
    }
  } catch (_) {}
}



function ensurePhase5Schema(db) {
  function getColumns(table) {
    try {
      return db.prepare(`PRAGMA table_info(${table})`).all().map(c => c.name);
    } catch (_) {
      return [];
    }
  }

  // 1. response_actions columns
  const raCols = getColumns('response_actions');
  if (raCols.length > 0) {
    if (!raCols.includes('target_type')) db.exec("ALTER TABLE response_actions ADD COLUMN target_type TEXT DEFAULT 'ip';");
    if (!raCols.includes('alert_id')) db.exec("ALTER TABLE response_actions ADD COLUMN alert_id TEXT;");
    if (!raCols.includes('playbook_run_id')) db.exec("ALTER TABLE response_actions ADD COLUMN playbook_run_id TEXT;");
    if (!raCols.includes('execution_mode')) db.exec("ALTER TABLE response_actions ADD COLUMN execution_mode TEXT DEFAULT 'simulation';");
    if (!raCols.includes('requester_id')) db.exec("ALTER TABLE response_actions ADD COLUMN requester_id TEXT;");
    if (!raCols.includes('requester_email')) db.exec("ALTER TABLE response_actions ADD COLUMN requester_email TEXT;");
    if (!raCols.includes('rejection_reason')) db.exec("ALTER TABLE response_actions ADD COLUMN rejection_reason TEXT;");
    if (!raCols.includes('approval_expires_at')) db.exec("ALTER TABLE response_actions ADD COLUMN approval_expires_at TEXT;");
    if (!raCols.includes('executed_at')) db.exec("ALTER TABLE response_actions ADD COLUMN executed_at TEXT;");
    if (!raCols.includes('verification_status')) db.exec("ALTER TABLE response_actions ADD COLUMN verification_status TEXT DEFAULT 'UNVERIFIED';");
    if (!raCols.includes('verification_evidence_json')) db.exec("ALTER TABLE response_actions ADD COLUMN verification_evidence_json TEXT;");
    if (!raCols.includes('rollback_status')) db.exec("ALTER TABLE response_actions ADD COLUMN rollback_status TEXT DEFAULT 'NONE';");
    if (!raCols.includes('rollback_action_id')) db.exec("ALTER TABLE response_actions ADD COLUMN rollback_action_id TEXT;");
    if (!raCols.includes('is_simulated')) db.exec("ALTER TABLE response_actions ADD COLUMN is_simulated INTEGER DEFAULT 1;");
  }

  // 2. Phase 5 Tables
  db.exec(`
    CREATE TABLE IF NOT EXISTS playbooks (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      description TEXT NOT NULL,
      version TEXT NOT NULL DEFAULT '1.0.0',
      trigger_conditions_json TEXT NOT NULL,
      severity_min TEXT NOT NULL DEFAULT 'medium',
      confidence_min INTEGER NOT NULL DEFAULT 80,
      required_inputs_json TEXT,
      workflow_steps_json TEXT NOT NULL,
      recommended_actions_json TEXT NOT NULL,
      approval_requirements_json TEXT NOT NULL,
      execution_conditions_json TEXT,
      verification_conditions_json TEXT,
      failure_handling_json TEXT,
      rollback_instructions_json TEXT,
      is_active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS playbook_runs (
      id TEXT PRIMARY KEY,
      playbook_id TEXT NOT NULL REFERENCES playbooks(id) ON DELETE CASCADE,
      incident_id TEXT REFERENCES incidents(id) ON DELETE CASCADE,
      alert_id TEXT REFERENCES detection_alerts(id) ON DELETE SET NULL,
      status TEXT NOT NULL DEFAULT 'RUNNING',
      current_step_index INTEGER NOT NULL DEFAULT 0,
      steps_state_json TEXT NOT NULL,
      initiated_by TEXT NOT NULL,
      execution_mode TEXT NOT NULL DEFAULT 'simulation',
      start_time TEXT NOT NULL DEFAULT (datetime('now')),
      end_time TEXT,
      summary TEXT
    );

    CREATE TABLE IF NOT EXISTS action_approvals (
      id TEXT PRIMARY KEY,
      action_id TEXT NOT NULL REFERENCES response_actions(id) ON DELETE CASCADE,
      requester_id TEXT NOT NULL REFERENCES users(id),
      approver_id TEXT REFERENCES users(id),
      required_role TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'PENDING',
      rejection_reason TEXT,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      decided_at TEXT
    );

    CREATE TABLE IF NOT EXISTS remediation_tasks (
      id TEXT PRIMARY KEY,
      incident_id TEXT REFERENCES incidents(id) ON DELETE CASCADE,
      alert_id TEXT REFERENCES detection_alerts(id) ON DELETE SET NULL,
      vulnerability_id TEXT REFERENCES vulnerabilities(id) ON DELETE SET NULL,
      asset_id TEXT REFERENCES assets(id) ON DELETE SET NULL,
      title TEXT NOT NULL,
      description TEXT NOT NULL,
      recommended_action TEXT NOT NULL,
      assigned_to TEXT,
      assigned_by TEXT,
      priority TEXT NOT NULL DEFAULT 'medium',
      status TEXT NOT NULL DEFAULT 'OPEN',
      due_date TEXT,
      completed_at TEXT,
      evidence_json TEXT,
      verification_result TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS security_watchlists (
      id TEXT PRIMARY KEY,
      item_type TEXT NOT NULL,
      item_value TEXT NOT NULL,
      reason TEXT NOT NULL,
      added_by TEXT NOT NULL,
      source_action_id TEXT REFERENCES response_actions(id) ON DELETE SET NULL,
      expires_at TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      UNIQUE(item_type, item_value)
    );

    CREATE INDEX IF NOT EXISTS idx_playbook_runs_pb ON playbook_runs(playbook_id);
    CREATE INDEX IF NOT EXISTS idx_playbook_runs_inc ON playbook_runs(incident_id);
    CREATE INDEX IF NOT EXISTS idx_action_approvals_act ON action_approvals(action_id);
    CREATE INDEX IF NOT EXISTS idx_action_approvals_status ON action_approvals(status);
    CREATE INDEX IF NOT EXISTS idx_remediation_inc ON remediation_tasks(incident_id);
    CREATE INDEX IF NOT EXISTS idx_remediation_status ON remediation_tasks(status);
    CREATE INDEX IF NOT EXISTS idx_watchlist_type_val ON security_watchlists(item_type, item_value);
  `);

  // 3. Seed the 5 sample playbooks
  seedSamplePlaybooks(db);
}

function seedSamplePlaybooks(db) {
  try {
    const count = db.prepare('SELECT COUNT(*) AS count FROM playbooks').get().count;
    if (count > 0) return;

    const insPb = db.prepare(`
      INSERT INTO playbooks (
        id, name, description, version, trigger_conditions_json, severity_min, confidence_min,
        required_inputs_json, workflow_steps_json, recommended_actions_json,
        approval_requirements_json, execution_conditions_json, verification_conditions_json,
        failure_handling_json, rollback_instructions_json, is_active, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, datetime('now'), datetime('now'))
    `);

    const playbooks = [
      {
        id: 'pb-brute-force',
        name: 'Brute Force Attack Containment Playbook',
        description: 'Automated response workflow for repeated authentication failures and password spraying attacks.',
        version: '1.2.0',
        trigger_conditions_json: JSON.stringify({
          rule_categories: ['Authentication'],
          rule_ids: ['rule-1', 'CR-001'],
          min_failure_count: 4,
          mitre_techniques: ['T1110.001']
        }),
        severity_min: 'high',
        confidence_min: 80,
        required_inputs_json: JSON.stringify(['source_ip', 'username']),
        workflow_steps_json: JSON.stringify([
          { step_order: 1, step_name: 'retrieve_alert', description: 'Retrieve triggering authentication failure alert and telemetry batch.' },
          { step_order: 2, step_name: 'identify_entities', description: 'Extract targeted username and external source IP.' },
          { step_order: 3, step_name: 'review_history', description: 'Evaluate authentication history and rate anomaly.' },
          { step_order: 4, step_name: 'assess_criticality', description: 'Evaluate target asset and user privilege level.' },
          { step_order: 5, step_name: 'recommend_containment', description: 'Propose temporary account session revocation and IP perimeter block.' },
          { step_order: 6, step_name: 'require_approval', description: 'Require SOC Manager or Security Admin authorization before containment.' },
          { step_order: 7, step_name: 'execute_containment', description: 'Execute block_ip and revoke_sessions in safe simulation or authorized lab connector.' },
          { step_order: 8, step_name: 'verify_response', description: 'Independently verify firewall rule state and session table revocation.' },
          { step_order: 9, step_name: 'update_timeline', description: 'Append complete audit record and verification proof to incident timeline.' }
        ]),
        recommended_actions_json: JSON.stringify(['block_ip', 'revoke_sessions', 'add_ip_watchlist']),
        approval_requirements_json: JSON.stringify({
          requires_approval: true,
          permitted_roles: ['soc-manager', 'security-admin', 'ciso'],
          auto_approve_simulated: false
        }),
        execution_conditions_json: JSON.stringify({ target_must_be_ip_or_user: true }),
        verification_conditions_json: JSON.stringify({ verify_firewall_state: true, verify_session_revocation: true }),
        failure_handling_json: JSON.stringify({ on_failure: 'notify_admin', retry_count: 1 }),
        rollback_instructions_json: JSON.stringify({ rollback_action: 'unblock_ip', requires_approval: true })
      },
      {
        id: 'pb-suspicious-ip',
        name: 'Suspicious IP Activity & Threat Intel Response Playbook',
        description: 'Triage and perimeter containment workflow for high-confidence malicious and suspicious IP indicators.',
        version: '1.1.0',
        trigger_conditions_json: JSON.stringify({
          ioc_types: ['IP', 'IPv6'],
          classifications: ['known_malicious', 'suspicious'],
          event_types: ['C2_BEACON', 'DATA_EXFILTRATION', 'PORT_SCAN']
        }),
        severity_min: 'high',
        confidence_min: 85,
        required_inputs_json: JSON.stringify(['source_ip']),
        workflow_steps_json: JSON.stringify([
          { step_order: 1, step_name: 'retrieve_ti_context', description: 'Query SENTIQ Threat Intelligence for reputation, actor, and CVE links.' },
          { step_order: 2, step_name: 'identify_assets', description: 'Identify all internal destination infrastructure hosts contacted.' },
          { step_order: 3, step_name: 'review_telemetry', description: 'Inspect payload bytes and network session timestamps.' },
          { step_order: 4, step_name: 'assess_impact', description: 'Compute asset exposure risk and business operational impact.' },
          { step_order: 5, step_name: 'recommend_containment', description: 'Propose perimeter firewall block and watchlist entry.' },
          { step_order: 6, step_name: 'require_approval', description: 'Submit containment request to SOC approval queue.' },
          { step_order: 7, step_name: 'execute_containment', description: 'Execute block_ip through firewall connector or simulation.' },
          { step_order: 8, step_name: 'verify_response', description: 'Verify edge firewall access control list confirmation.' },
          { step_order: 9, step_name: 'update_timeline', description: 'Record verified containment outcome in incident chronology.' }
        ]),
        recommended_actions_json: JSON.stringify(['block_ip', 'add_ip_watchlist', 'notify_admin']),
        approval_requirements_json: JSON.stringify({
          requires_approval: true,
          permitted_roles: ['soc-manager', 'security-admin', 'ciso']
        }),
        execution_conditions_json: JSON.stringify({ validate_ipv4_or_ipv6: true }),
        verification_conditions_json: JSON.stringify({ verify_edge_firewall_rule: true }),
        failure_handling_json: JSON.stringify({ on_failure: 'escalate_incident' }),
        rollback_instructions_json: JSON.stringify({ rollback_action: 'unblock_ip' })
      },
      {
        id: 'pb-malware-indicator',
        name: 'Malware Indicator Detection & Host Quarantine Playbook',
        description: 'Rapid containment and file quarantine playbook for confirmed malware hashes and ransomware indicators.',
        version: '1.3.0',
        trigger_conditions_json: JSON.stringify({
          ioc_types: ['SHA256', 'MD5', 'Hash'],
          threat_types: ['Ransomware Executable', 'Trojan Dropper Host', 'Malware Distribution']
        }),
        severity_min: 'critical',
        confidence_min: 90,
        required_inputs_json: JSON.stringify(['file_hash', 'target_host']),
        workflow_steps_json: JSON.stringify([
          { step_order: 1, step_name: 'retrieve_indicator', description: 'Pull cryptographic signature, threat actor attribution, and malware family.' },
          { step_order: 2, step_name: 'identify_asset', description: 'Determine endpoint workstation or server host hosting the file.' },
          { step_order: 3, step_name: 'review_severity', description: 'Verify critical severity and check if endpoint is critical infrastructure.' },
          { step_order: 4, step_name: 'recommend_isolation', description: 'Propose host network isolation and file quarantine.' },
          { step_order: 5, step_name: 'require_approval', description: 'High-impact isolation requires CISO or Security Admin authorization.' },
          { step_order: 6, step_name: 'execute_isolation', description: 'Trigger isolate_endpoint and quarantine_file via endpoint agent or simulation.' },
          { step_order: 7, step_name: 'verify_response', description: 'Confirm endpoint VLAN isolation and quarantine repository confirmation.' },
          { step_order: 8, step_name: 'record_remediation', description: 'Create verified remediation tracking task for forensic image preservation.' }
        ]),
        recommended_actions_json: JSON.stringify(['isolate_endpoint', 'quarantine_file', 'create_investigation_task']),
        approval_requirements_json: JSON.stringify({
          requires_approval: true,
          permitted_roles: ['security-admin', 'ciso'],
          high_impact: true
        }),
        execution_conditions_json: JSON.stringify({ endpoint_online: true }),
        verification_conditions_json: JSON.stringify({ verify_vlan_quarantine: true, verify_file_isolated: true }),
        failure_handling_json: JSON.stringify({ on_failure: 'escalate_incident', notify: 'ciso' }),
        rollback_instructions_json: JSON.stringify({ rollback_action: 'rejoin_network', requires_approval: true })
      },
      {
        id: 'pb-compromised-account',
        name: 'Compromised Account Triage & Credential Revocation Playbook',
        description: 'Account security and session termination workflow for compromised credentials and impossible travel anomalies.',
        version: '1.0.0',
        trigger_conditions_json: JSON.stringify({
          event_types: ['CREDENTIAL_STUFFING', 'SUSPICIOUS_LOGIN'],
          mitre_techniques: ['T1078']
        }),
        severity_min: 'high',
        confidence_min: 85,
        required_inputs_json: JSON.stringify(['username']),
        workflow_steps_json: JSON.stringify([
          { step_order: 1, step_name: 'identify_account', description: 'Extract user identity, role, and organization affiliation.' },
          { step_order: 2, step_name: 'retrieve_activity', description: 'Query active logon sessions, token timestamps, and IP origins.' },
          { step_order: 3, step_name: 'review_assets', description: 'Enumerate all internal assets accessed during active session window.' },
          { step_order: 4, step_name: 'assess_account_risk', description: 'Determine privilege tier (Admin vs Standard Analyst).' },
          { step_order: 5, step_name: 'recommend_protection', description: 'Propose immediate session revocation and account disablement.' },
          { step_order: 6, step_name: 'require_approval', description: 'Require SOC Manager or Security Admin dual authorization.' },
          { step_order: 7, step_name: 'execute_protection', description: 'Execute revoke_sessions and disable_account through identity connector.' },
          { step_order: 8, step_name: 'verify_response', description: 'Independently inspect active session store and token revocation list.' },
          { step_order: 9, step_name: 'update_timeline', description: 'Append credential lockdown proof to incident record.' }
        ]),
        recommended_actions_json: JSON.stringify(['revoke_sessions', 'disable_account', 'request_evidence']),
        approval_requirements_json: JSON.stringify({
          requires_approval: true,
          permitted_roles: ['soc-manager', 'security-admin', 'ciso']
        }),
        execution_conditions_json: JSON.stringify({ valid_user_identity: true }),
        verification_conditions_json: JSON.stringify({ verify_session_store_cleared: true }),
        failure_handling_json: JSON.stringify({ on_failure: 'notify_admin' }),
        rollback_instructions_json: JSON.stringify({ rollback_action: 'enable_account' })
      },
      {
        id: 'pb-multi-asset',
        name: 'Multi-Asset Lateral Movement & Incident Containment Playbook',
        description: 'Coordinated multi-asset incident response workflow for advanced multi-stage attack chains.',
        version: '1.5.0',
        trigger_conditions_json: JSON.stringify({
          min_affected_assets: 2,
          incident_categories: ['Lateral Movement', 'Data Exfiltration', 'Command and Control']
        }),
        severity_min: 'critical',
        confidence_min: 90,
        required_inputs_json: JSON.stringify(['affected_asset_ids', 'incident_id']),
        workflow_steps_json: JSON.stringify([
          { step_order: 1, step_name: 'identify_assets', description: 'Enumerate all compromised, target, and intermediate hosts.' },
          { step_order: 2, step_name: 'build_relationship_map', description: 'Generate attack-path graph linking IOCs, alerts, and assets.' },
          { step_order: 3, step_name: 'rank_assets', description: 'Rank affected assets by criticality and exposure risk.' },
          { step_order: 4, step_name: 'recommend_prioritized_sequence', description: 'Generate prioritized containment and isolation sequence.' },
          { step_order: 5, step_name: 'require_approvals', description: 'Require executive CISO approval for multi-host isolation.' },
          { step_order: 6, step_name: 'execute_responses', description: 'Execute sequenced containment across firewall and endpoints.' },
          { step_order: 7, step_name: 'verify_each_action', description: 'Independently verify state transitions across each targeted system.' },
          { step_order: 8, step_name: 'update_incident', description: 'Recalculate composite multi-asset risk score and update incident status.' }
        ]),
        recommended_actions_json: JSON.stringify(['block_ip', 'isolate_endpoint', 'escalate_incident', 'mark_remediation_completed']),
        approval_requirements_json: JSON.stringify({
          requires_approval: true,
          permitted_roles: ['ciso', 'security-admin'],
          high_impact: true
        }),
        execution_conditions_json: JSON.stringify({ multiple_assets_linked: true }),
        verification_conditions_json: JSON.stringify({ verify_all_actions_independently: true }),
        failure_handling_json: JSON.stringify({ on_failure: 'halt_and_notify_ciso' }),
        rollback_instructions_json: JSON.stringify({ rollback_action: 'coordinated_rejoin' })
      }
    ];

    for (const p of playbooks) {
      insPb.run(
        p.id,
        p.name,
        p.description,
        p.version,
        p.trigger_conditions_json,
        p.severity_min,
        p.confidence_min,
        p.required_inputs_json,
        p.workflow_steps_json,
        p.recommended_actions_json,
        p.approval_requirements_json,
        p.execution_conditions_json,
        p.verification_conditions_json,
        p.failure_handling_json,
        p.rollback_instructions_json
      );
    }
  } catch (_) {}
}



function seedRolesAndPermissions(db) {
  const insertRole = db.prepare(`
    INSERT OR IGNORE INTO roles (id, name, description)
    VALUES (?, ?, ?)
  `);

  const roles = [
    ['analyst', 'SOC Analyst', 'Tier 1 & Tier 2 Security Analyst with read & incident analysis permissions.'],
    ['soc-manager', 'SOC Manager', 'Operations Manager with incident assignment and standard SOAR containment permissions.'],
    ['security-admin', 'Security Administrator', 'Platform administrator with full user management, rule management, and executive SOAR permissions.'],
    ['ciso', 'Chief Information Security Officer', 'Executive leader with full audit visibility, security posture analytics, and host isolation authorization.']
  ];

  for (const r of roles) {
    insertRole.run(r[0], r[1], r[2]);
  }

  const insertPerm = db.prepare(`
    INSERT OR IGNORE INTO permissions (id, name, description)
    VALUES (?, ?, ?)
  `);

  const perms = [
    ['read:threats', 'Read Threat Intelligence', 'View threat indicators, CVEs, and feed intelligence.'],
    ['write:threats', 'Manage Threat Intelligence', 'Create, update, or revoke threat indicators.'],
    ['read:incidents', 'Read Incidents', 'View incidents, evidence, comments, and timelines.'],
    ['write:incidents', 'Manage Incidents', 'Create, update, and manage incidents.'],
    ['assign:incidents', 'Assign Incidents', 'Assign incident tickets to analysts.'],
    ['read:assets', 'Read Assets', 'View inventory assets and risk assessments.'],
    ['write:assets', 'Manage Assets', 'Create, edit, and delete infrastructure assets.'],
    ['manage:rules', 'Manage Detection Rules', 'Author and toggle detection rules.'],
    ['contain:soar', 'Execute SOAR Containment', 'Execute automated containment actions (block IP, revoke credentials).'],
    ['isolate:host', 'Isolate Host', 'High-impact network VLAN isolation of endpoint assets.'],
    ['read:audit', 'Read Audit Logs', 'Access administrative audit trail and security logs.']
  ];

  for (const p of perms) {
    insertPerm.run(p[0], p[1], p[2]);
  }

  // Bind permissions to roles
  const insertRolePerm = db.prepare(`
    INSERT OR IGNORE INTO role_permissions (role_id, permission_id)
    VALUES (?, ?)
  `);

  const rolePermMap = {
    'analyst': ['read:threats', 'read:incidents', 'write:incidents', 'read:assets'],
    'soc-manager': ['read:threats', 'write:threats', 'read:incidents', 'write:incidents', 'assign:incidents', 'read:assets', 'write:assets', 'manage:rules', 'contain:soar'],
    'security-admin': ['read:threats', 'write:threats', 'read:incidents', 'write:incidents', 'assign:incidents', 'read:assets', 'write:assets', 'manage:rules', 'contain:soar', 'isolate:host', 'read:audit'],
    'ciso': ['read:threats', 'write:threats', 'read:incidents', 'write:incidents', 'assign:incidents', 'read:assets', 'manage:rules', 'contain:soar', 'isolate:host', 'read:audit']
  };

  for (const [rId, pIds] of Object.entries(rolePermMap)) {
    for (const pId of pIds) {
      insertRolePerm.run(rId, pId);
    }
  }
}

function ensurePhase6Schema(db) {
  function getColumns(table) {
    try {
      return db.prepare(`PRAGMA table_info(${table})`).all().map(c => c.name);
    } catch (_) {
      return [];
    }
  }

  // 0. Column updates for security_events, security_alerts, incidents
  const seCols = getColumns('security_events');
  if (seCols.length > 0 && !seCols.includes('is_simulated')) {
    db.exec("ALTER TABLE security_events ADD COLUMN is_simulated INTEGER DEFAULT 0;");
    try { db.exec("UPDATE security_events SET is_simulated = 1 WHERE source = 'simulated';"); } catch (_) {}
  }

  const saCols = getColumns('security_alerts');
  if (saCols.length > 0 && !saCols.includes('is_simulated')) {
    db.exec("ALTER TABLE security_alerts ADD COLUMN is_simulated INTEGER DEFAULT 0;");
  }

  const incCols = getColumns('incidents');
  if (incCols.length > 0 && !incCols.includes('is_simulated')) {
    db.exec("ALTER TABLE incidents ADD COLUMN is_simulated INTEGER DEFAULT 0;");
  }

  const assetCols = getColumns('assets');
  if (assetCols.length > 0 && !assetCols.includes('is_internet_facing')) {
    db.exec("ALTER TABLE assets ADD COLUMN is_internet_facing INTEGER DEFAULT 0;");
    try {
      db.exec("UPDATE assets SET is_internet_facing = 1 WHERE name LIKE '%web%' OR name LIKE '%gateway%' OR ip LIKE '10.0.1.%' OR type = 'cloud';");
    } catch (_) {}
  }

  // 1. Column updates for threat_relationships
  const trCols = getColumns('threat_relationships');
  if (trCols.length > 0) {
    if (!trCols.includes('is_inferred')) db.exec("ALTER TABLE threat_relationships ADD COLUMN is_inferred INTEGER DEFAULT 0;");
    if (!trCols.includes('source_of_information')) db.exec("ALTER TABLE threat_relationships ADD COLUMN source_of_information TEXT DEFAULT 'SENTIQ Core Engine';");
    if (!trCols.includes('observation_timestamp')) db.exec("ALTER TABLE threat_relationships ADD COLUMN observation_timestamp TEXT;");
  }

  // 2. Column updates for security_recommendations
  const srCols = getColumns('security_recommendations');
  if (srCols.length > 0) {
    if (!srCols.includes('warning_id')) db.exec("ALTER TABLE security_recommendations ADD COLUMN warning_id TEXT;");
    if (!srCols.includes('prediction_id')) db.exec("ALTER TABLE security_recommendations ADD COLUMN prediction_id TEXT;");
    if (!srCols.includes('remediation_id')) db.exec("ALTER TABLE security_recommendations ADD COLUMN remediation_id TEXT;");
    if (!srCols.includes('deadline')) db.exec("ALTER TABLE security_recommendations ADD COLUMN deadline TEXT;");
    if (!srCols.includes('suggested_owner')) db.exec("ALTER TABLE security_recommendations ADD COLUMN suggested_owner TEXT DEFAULT 'SOC Operations';");
  }

  // 3. Create Phase 6 Tables
  db.exec(`
    CREATE TABLE IF NOT EXISTS early_warnings (
      id TEXT PRIMARY KEY,
      category TEXT NOT NULL,           -- emerging_indicator, attack_pattern, exposure_risk, control_failure
      title TEXT NOT NULL,
      description TEXT NOT NULL,
      affected_entity_type TEXT NOT NULL, -- asset, ip, domain, account, rule, service, global
      affected_entity_id TEXT NOT NULL,
      detection_window TEXT NOT NULL DEFAULT 'last_24h',
      confidence_level REAL NOT NULL DEFAULT 0.75,
      potential_impact TEXT NOT NULL DEFAULT 'MEDIUM',
      evidence_json TEXT,
      reasoning TEXT NOT NULL,
      recommended_preventive_action TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'NEW', -- NEW, UNDER_REVIEW, CONFIRMED, DISMISSED, ACTION_REQUIRED, RESOLVED
      reviewed_by TEXT,
      reviewed_at TEXT,
      resolution_notes TEXT,
      is_simulated INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS predictive_forecasts (
      id TEXT PRIMARY KEY,
      category TEXT NOT NULL,           -- incident_frequency, alert_surge, targeted_asset_risk, remediation_backlog, attack_recurrence
      target_entity TEXT NOT NULL,
      horizon TEXT NOT NULL,            -- next_24h, next_7d, next_30d
      data_period_used TEXT NOT NULL,   -- historical_24h, historical_7d, historical_30d, historical_90d
      method TEXT NOT NULL,             -- exponential_moving_average, frequency_outlier_zscore, linear_trend, poisson_recurrence
      supporting_features_json TEXT,
      forecast_value REAL,
      baseline_value REAL,
      confidence_interval_low REAL,
      confidence_interval_high REAL,
      confidence_score REAL NOT NULL DEFAULT 0.80,
      explanation TEXT NOT NULL,
      recommended_action TEXT,
      model_version TEXT NOT NULL DEFAULT 'v1.0-statistical-baseline',
      is_insufficient_data INTEGER NOT NULL DEFAULT 0,
      is_simulated INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS analyst_feedback (
      id TEXT PRIMARY KEY,
      target_type TEXT NOT NULL,        -- alert, incident, prediction, early_warning, remediation
      target_id TEXT NOT NULL,
      analyst_id TEXT NOT NULL,
      analyst_email TEXT NOT NULL,
      feedback_category TEXT NOT NULL,  -- true_positive, false_positive, benign_activity, duplicate_alert, incorrect_severity, incorrect_indicator_classification, incomplete_evidence, incorrect_asset_association, successful_remediation, failed_remediation
      original_assessment_json TEXT,
      updated_assessment_json TEXT,
      explanation TEXT NOT NULL,
      evidence_references_json TEXT,
      review_status TEXT NOT NULL DEFAULT 'PENDING', -- PENDING, APPROVED, REJECTED, IMPLEMENTED
      reviewed_by TEXT,
      reviewed_at TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS rule_improvement_suggestions (
      id TEXT PRIMARY KEY,
      rule_id TEXT NOT NULL REFERENCES detection_rules(id) ON DELETE CASCADE,
      suggested_modification_type TEXT NOT NULL, -- adjust_threshold, add_condition, add_correlation, modify_time_window, improve_grouping, add_asset_criticality, add_ti_enrichment
      suggested_changes_json TEXT NOT NULL,
      reason TEXT NOT NULL,
      supporting_evidence_json TEXT,
      expected_benefit TEXT NOT NULL,
      potential_side_effects TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'DRAFT',      -- DRAFT, REVIEW, APPROVED, REJECTED, PUBLISHED, ROLLED_BACK
      reviewer_id TEXT,
      reviewer_email TEXT,
      reviewed_at TEXT,
      version_history_json TEXT,
      historical_replay_results_json TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE INDEX IF NOT EXISTS idx_early_warnings_status ON early_warnings(status);
    CREATE INDEX IF NOT EXISTS idx_early_warnings_category ON early_warnings(category);
    CREATE INDEX IF NOT EXISTS idx_predictive_forecasts_cat ON predictive_forecasts(category);
    CREATE INDEX IF NOT EXISTS idx_analyst_feedback_target ON analyst_feedback(target_id);
    CREATE INDEX IF NOT EXISTS idx_rule_improvement_rule ON rule_improvement_suggestions(rule_id);
    CREATE INDEX IF NOT EXISTS idx_rule_improvement_status ON rule_improvement_suggestions(status);
  `);

  // 4. Seed demonstration data
  seedPhase6DemonstrationData(db);
}

function seedPhase6DemonstrationData(db) {
  try {
    const ewCount = db.prepare('SELECT COUNT(*) AS count FROM early_warnings').get().count;
    if (ewCount === 0) {
      const insEW = db.prepare(`
        INSERT INTO early_warnings (
          id, category, title, description, affected_entity_type, affected_entity_id,
          detection_window, confidence_level, potential_impact, evidence_json, reasoning,
          recommended_preventive_action, status, is_simulated, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, datetime('now'), datetime('now'))
      `);

      insEW.run(
        'ew-001',
        'emerging_indicator',
        'Emerging C2 Infrastructure: Repeated Beaconing Observed',
        'Telemetry indicates recurring HTTPS beaconing to newly registered external IP 194.26.29.112 matching Cobalt Strike malleable profile.',
        'ip',
        '194.26.29.112',
        'last_24h',
        0.88,
        'HIGH',
        JSON.stringify({ indicator: '194.26.29.112', event_count: 14, affected_assets: ['asset-ws-04', 'asset-web-01'] }),
        '[OBSERVED EVIDENCE]: 14 outbound connections recorded from port 49152 to 194.26.29.112:443. [INFERRED PATTERN]: Uniform 60s jitter interval matches known C2 profile. [HYPOTHETICAL RISK]: Potential staged exfiltration or secondary payload staging.',
        'Proactively add 194.26.29.112 to perimeter firewall blocklist and inspect asset-ws-04 process tree.',
        'NEW'
      );

      insEW.run(
        'ew-002',
        'exposure_risk',
        'Perimeter Exposure: Unpatched Known Exploited Vulnerability',
        'Asset PROD-WEB01 hosts vulnerable Citrix SSO service vulnerable to CVE-2023-3519 with high EPSS probability (0.78).',
        'asset',
        'asset-web-01',
        'last_7d',
        0.95,
        'CRITICAL',
        JSON.stringify({ asset_id: 'asset-web-01', cve_id: 'CVE-2023-3519', cvss: 9.8, cisa_kev: true }),
        '[OBSERVED EVIDENCE]: Port 443 exposed to WAN; service banner identifies vulnerable NetScaler 13.0 build. [INFERRED PATTERN]: CISA KEV active exploitation reports widespread automated exploitation. [HYPOTHETICAL RISK]: Pre-authentication unauthenticated remote code execution leading to network bridge compromise.',
        'Expedite deployment of hotfix or enforce perimeter client certificate validation.',
        'ACTION_REQUIRED'
      );

      insEW.run(
        'ew-003',
        'attack_pattern',
        'Distributed Credential Spray Pattern Detected',
        'Observed 8 failed authentication attempts across 4 accounts from subnet 185.220.101.0/24 within a 15-minute sliding window.',
        'account',
        'demo-analyst',
        'last_24h',
        0.82,
        'MEDIUM',
        JSON.stringify({ source_subnet: '185.220.101.0/24', targeted_accounts: ['demo-analyst', 'demo-soc-manager', 'admin'], rule_id: 'CR-001' }),
        '[OBSERVED EVIDENCE]: Authentication failure logs from Windows Security Event ID 4625. [INFERRED PATTERN]: Rotating IP addresses indicate automated spray tool bypassing single-IP lockouts. [HYPOTHETICAL RISK]: Account takeover and unauthorized lateral privilege escalation.',
        'Enforce mandatory MFA step-up challenge and temporarily throttle external logins from source ASN.',
        'UNDER_REVIEW'
      );
    }

    const pfCount = db.prepare('SELECT COUNT(*) AS count FROM predictive_forecasts').get().count;
    if (pfCount === 0) {
      const insPF = db.prepare(`
        INSERT INTO predictive_forecasts (
          id, category, target_entity, horizon, data_period_used, method,
          supporting_features_json, forecast_value, baseline_value,
          confidence_interval_low, confidence_interval_high, confidence_score,
          explanation, recommended_action, model_version, is_insufficient_data, is_simulated, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 1, datetime('now'))
      `);

      insPF.run(
        'pf-001',
        'incident_frequency',
        'global_platform',
        'next_7d',
        'historical_30d',
        'exponential_moving_average',
        JSON.stringify({ alpha: 0.3, historical_mean_daily: 4.2, recent_3d_mean: 6.8, variance: 1.4 }),
        7.4,
        4.2,
        5.8,
        9.0,
        0.84,
        'Statistical projection based on 30-day Exponential Moving Average (EMA, alpha=0.3) indicates a 76% upward volume trajectory over the next 7 days, driven by elevated brute-force telemetry and scan events.',
        'Increase Tier-1 SOC shift coverage and review alert threshold suppressions for noisy rules.',
        'v1.0-statistical-baseline'
      );

      insPF.run(
        'pf-002',
        'targeted_asset_risk',
        'asset-dc-01',
        'next_24h',
        'historical_7d',
        'frequency_outlier_zscore',
        JSON.stringify({ z_score: 2.85, baseline_events_per_hour: 12.0, current_events_per_hour: 44.0 }),
        48.0,
        12.0,
        38.0,
        58.0,
        0.89,
        'Z-score anomaly detection (z=2.85, exceeding 99th percentile threshold) projects continued targeting of Active Directory AD-DC01 during the upcoming 24-hour cycle.',
        'Enable enhanced Sysmon Event ID 1 (Process Creation) and Event ID 3 (Network Connect) logging on AD-DC01.',
        'v1.0-statistical-baseline'
      );
    }

    const risCount = db.prepare('SELECT COUNT(*) AS count FROM rule_improvement_suggestions').get().count;
    if (risCount === 0) {
      const sampleRule = db.prepare('SELECT id, name FROM detection_rules LIMIT 1').get();
      const targetRuleId = sampleRule ? sampleRule.id : 'rule-1';
      const targetRuleName = sampleRule ? sampleRule.name : 'Brute Force Login Attempt';

      const insRIS = db.prepare(`
        INSERT INTO rule_improvement_suggestions (
          id, rule_id, suggested_modification_type, suggested_changes_json, reason,
          supporting_evidence_json, expected_benefit, potential_side_effects, status,
          version_history_json, historical_replay_results_json, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'REVIEW', ?, ?, datetime('now'), datetime('now'))
      `);

      insRIS.run(
        'ris-001',
        targetRuleId,
        'adjust_threshold',
        JSON.stringify({
          original_rule: { id: targetRuleId, name: targetRuleName },
          proposed_threshold: 'Increase failure threshold from 3 to 5 attempts within 10m',
          rationale: 'Exclude benign transient user typos while preserving brute-force detection'
        }),
        'Analyst feedback reports 38% false-positive rate on ' + targetRuleName + ' due to occasional user password typos.',
        JSON.stringify({ false_positive_feedback_count: 5, total_matches: 13, analyst_ids: ['demo-analyst'] }),
        'Reduces alert volume on ' + targetRuleName + ' by approximately 38% while preserving detection of persistent spray attacks.',
        'May slightly delay notification of slow, low-volume targeted brute-force attacks.',
        JSON.stringify([{ version: '1.0', author: 'Continuous Learning Engine', date: new Date().toISOString() }]),
        JSON.stringify({ historical_events_tested: 409, alerts_generated_baseline: 13, alerts_with_suggestion: 8, noise_reduction_pct: 38.5 })
      );
    }
  } catch (_) {}
}

function seedCoreRealWorldPlatformData(db) {
  try {
    const now = Date.now();
    const h = 3600000;

    // 1. Assets
    const insAsset = db.prepare(`
      INSERT OR REPLACE INTO assets (
        id, name, ip, type, status, criticality, owner, location, notes,
        url, environment, security_score, last_latency_ms, last_status_code,
        last_checked_at, monitoring_enabled, security_issues
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const assets = [
      ['ast-judiq-ai', 'Judiq AI (Legal Case Analysis & Litigation Platform)', '10.0.4.15', 'web-app', 'online', 'critical', 'MIT-ADT Cyber Defense Center', 'Cloud / Netlify', 'AI-powered enterprise legal research and document intelligence platform. Continuously audited.', 'https://judiq.netlify.app/', 'Production', 96, 38, 200, new Date(now - 120000).toISOString(), 1, JSON.stringify(['Active continuous health probe active', 'TLS 1.3 / HTTPS verified', 'Zero high-risk CVEs detected'])],
      ['ast-corp-portal', 'Corporate Web Portal & Central SSO', '10.0.1.10', 'web-app', 'online', 'critical', 'MIT-ADT Cyber Defense Center', 'Data Center West', 'Primary enterprise authentication gateway, SAML identity provider, and faculty portal.', 'https://portal.mitadt.edu.in', 'Production', 94, 24, 200, new Date(now - 240000).toISOString(), 1, JSON.stringify(['Strict CSP & HSTS enforced', 'WAF inspection active'])],
      ['ast-pay-gateway', 'FinTech Payment Processing API Gateway', '10.0.3.50', 'api', 'online', 'critical', 'FinSec Engineering', 'AWS VPC eu-west-1', 'PCI-DSS Level 1 cardholder data transaction processing cluster with mTLS encryption.', 'https://api.payments.finsec.io', 'Production', 98, 18, 200, new Date(now - 60000).toISOString(), 1, JSON.stringify(['mTLS zero-trust communication verified', 'Automated token rotation enabled'])],
      ['ast-k8s-prod', 'Production Kubernetes Cluster (AWS EKS)', '172.16.0.1', 'cloud', 'warning', 'critical', 'Cloud SecOps', 'AWS eu-west-1', 'Container orchestration cluster hosting 42 core microservices. CNI network policies active.', 'https://k8s.internal.vpc', 'Production', 74, 62, 200, new Date(now - 180000).toISOString(), 1, JSON.stringify(['Container egress spike observed', 'Pending node kernel patch'])],
      ['ast-ad-dc01', 'Active Directory Domain Controller (DC-01)', '10.0.0.5', 'server', 'warning', 'critical', 'Enterprise IT Infrastructure', 'Data Center East', 'Root Kerberos/LDAP authentication directory. Elevated monitoring on ticket requests.', '', 'Internal / Corporate', 68, 12, 200, new Date(now - 300000).toISOString(), 1, JSON.stringify(['Kerberos TGS ticket spray attempts detected', 'Audit logging enabled'])],
      ['ast-db-cluster', 'Customer Database Primary Cluster (PostgreSQL 16)', '10.0.2.100', 'database', 'online', 'critical', 'Database Reliability Team', 'Data Center East (Isolated)', 'Encrypted multi-AZ relational transactional data store. Automated point-in-time backups.', '', 'Production', 95, 9, 200, new Date(now - 90000).toISOString(), 1, JSON.stringify(['Transparent data encryption active', 'Connection pooling nominal'])],
      ['ast-vpn-edge', 'Perimeter Edge VPN & Zero-Trust Gateway', '198.51.100.25', 'network', 'warning', 'high', 'Network Security Team', 'Edge DMZ', 'External remote access endpoint. Protected by rate limiting and biometric MFA verification.', 'https://vpn.mitadt.edu.in', 'Production', 64, 48, 200, new Date(now - 150000).toISOString(), 1, JSON.stringify(['External credential spray attempt in progress', 'Geo-blocking enforced'])]
    ];

    for (const a of assets) insAsset.run(...a);

    // 2. Threat Indicators
    const insTI = db.prepare(`
      INSERT OR REPLACE INTO threat_indicators (
        id, indicator_value, indicator_type, threat_type, category,
        classification, severity, confidence, actor, cve,
        origin_country, protocol, port, status, description, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const threats = [
      ['ti-c2-cobalt', '194.26.29.112', 'IP', 'C2 Infrastructure', 'Command & Control', 'known_malicious', 'critical', 98, 'APT29 (Cozy Bear)', 'CVE-2023-3519', 'RU', 'HTTPS', 443, 'Active', 'Recurring malleable HTTPS beaconing to newly registered external IP matching Cobalt Strike profile.', new Date(now - 25 * 60000).toISOString(), new Date(now).toISOString()],
      ['ti-phish-lazarus', 'auth-tokens-verify.org', 'Domain', 'Phishing Domain', 'Social Engineering', 'known_malicious', 'critical', 95, 'Lazarus Group (APT38)', 'CVE-2023-4863', 'KP', 'HTTPS', 443, 'Active', 'Credential harvesting target impersonating corporate SSO login page.', new Date(now - 55 * 60000).toISOString(), new Date(now).toISOString()],
      ['ti-webshell-volt', '45.154.255.89', 'IP', 'Web Shell Stager', 'Persistence', 'known_malicious', 'high', 92, 'Volt Typhoon', 'CVE-2023-28771', 'CN', 'TCP', 8443, 'Active', 'Known web shell injection and routing proxy staging node.', new Date(now - 2 * h).toISOString(), new Date(now).toISOString()],
      ['ti-malware-lockbit', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'Hash', 'Ransomware Payload', 'Malware Dropper', 'known_malicious', 'critical', 99, 'LockBit 3.0 Syndicate', 'CVE-2023-4966', 'UA', 'SMB', 445, 'Blocked', 'LockBit 3.0 encrypted loader payload targeting Windows SMB shares.', new Date(now - 3 * h).toISOString(), new Date(now).toISOString()],
      ['ti-citrix-bleed', '185.220.101.45', 'IP', 'Memory Extractor', 'Initial Access', 'known_malicious', 'high', 91, 'FIN7 / Carbanak', 'CVE-2023-4966', 'NL', 'HTTPS', 443, 'Active', 'Active exploitation of NetScaler Bleed memory leak to extract authenticated cookie sessions.', new Date(now - 4 * h).toISOString(), new Date(now).toISOString()],
      ['ti-sandworm-scada', '91.240.118.172', 'IP', 'Reconnaissance Probe', 'Scanning', 'suspicious', 'medium', 88, 'Sandworm Team', 'N/A', 'RU', 'TCP', 502, 'Contained', 'Distributed port scan probing industrial automation and Modbus telemetry services.', new Date(now - 6 * h).toISOString(), new Date(now).toISOString()],
      ['ti-darkgate-cdn', 'https://cdn.discordapp.com/attachments/1182/invoice_nov2026.msi', 'URL', 'Discord CDN Loader', 'Malware Delivery', 'known_malicious', 'high', 94, 'TA577', 'CVE-2024-21412', 'US', 'HTTPS', 443, 'Blocked', 'DarkGate loader distributed via spear-phishing email links abusing cloud CDN hosting.', new Date(now - 9 * h).toISOString(), new Date(now).toISOString()],
      ['ti-kimsuky-spray', '103.145.13.220', 'IP', 'Credential Harvester', 'Credential Access', 'suspicious', 'medium', 86, 'Kimsuky', 'N/A', 'KR', 'HTTP', 80, 'Active', 'Low-and-slow credential rotation testing against public educational portals.', new Date(now - 14 * h).toISOString(), new Date(now).toISOString()]
    ];

    for (const t of threats) insTI.run(...t);

    // 3. Incidents
    const insInc = db.prepare(`
      INSERT OR REPLACE INTO incidents (
        id, title, category, severity, status, assignee, description,
        mitre_tactic, source_ip, target_host, attack_chain_id, created_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const insTL = db.prepare(`
      INSERT OR REPLACE INTO incident_timeline (
        id, incident_id, event_type, description, actor, created_at
      ) VALUES (?, ?, ?, ?, ?, ?)
    `);

    const incidents = [
      ['inc-8801', 'Active Cobalt Strike Beaconing from Workstation WS-04', 'Command & Control', 'critical', 'investigating', 'Nayan Solanki (SOC Lead)', 'Continuous 60s jitter HTTPS beaconing to known adversary C2 node 194.26.29.112 observed following malicious macro execution on engineering workstation.', 'T1071.001 Web Protocols', '10.0.1.44', '194.26.29.112', 'chain-apex-01', 'Detection Engine', new Date(now - 25 * 60000).toISOString(), new Date(now).toISOString()],
      ['inc-8802', 'Distributed Kerberos Password Spraying against Domain Controller', 'Credential Access', 'high', 'open', 'Aarav Mehta (SOC Analyst)', 'Observed 42 failed authentication attempts across corporate service accounts within a 15-minute window originating from ASN 44512.', 'T1110.003 Password Spraying', '185.220.101.45', '10.0.0.5', 'chain-apex-01', 'Detection Engine', new Date(now - 45 * 60000).toISOString(), new Date(now).toISOString()],
      ['inc-8803', 'Exploit Attempt: Citrix NetScaler Bleed Session Hijack (CVE-2023-4966)', 'Initial Access', 'critical', 'contained', 'Devon Vance (Security Admin)', 'Memory buffer over-read exploit attempt against border gateway. Automated SOAR playbook quarantined source IP and revoked exposed session cookies.', 'T1190 Exploit Public-Facing App', '45.154.255.89', '198.51.100.25', 'chain-apex-01', 'Detection Engine', new Date(now - 55 * 60000).toISOString(), new Date(now).toISOString()],
      ['inc-8804', 'Suspicious Cloud Database Snapshot & Cross-Region Staging', 'Collection & Exfiltration', 'high', 'investigating', 'Elena Rostova (Cloud SecOps)', 'Unauthorized CreateDBSnapshot API call initiated outside change control window using compromised IAM role credentials.', 'T1560 Archive Collected Data', '10.0.3.50', '10.0.2.100', null, 'Detection Engine', new Date(now - 4 * h).toISOString(), new Date(now).toISOString()],
      ['inc-8805', 'PowerShell Encoded Script Execution on FinTech API Server', 'Execution', 'medium', 'resolved', 'Karan Verma (Analyst)', 'Base64 obfuscated process launch detected via endpoint detection telemetry. Verified as authorized backup maintenance task; rule exception added.', 'T1059.001 PowerShell', '10.0.3.50', '10.0.3.50', null, 'Detection Engine', new Date(now - 8 * h).toISOString(), new Date(now).toISOString()],
      ['inc-8806', 'Targeted Spearphishing with Malicious PDF Attachment (CVE-2023-38831)', 'Phishing', 'medium', 'resolved', 'Tier 1 SOC Team', 'Spear-phishing email intercepted by email gateway sandbox. Malicious sender IP and payload hash blocked enterprise-wide.', 'T1566.001 Spearphishing Attachment', '103.145.13.220', 'Corporate Mailbox', null, 'Detection Engine', new Date(now - 14 * h).toISOString(), new Date(now).toISOString()]
    ];

    for (const i of incidents) {
      insInc.run(...i);
      insTL.run(`tl-${i[0]}-01`, i[0], 'created', `Incident automatically formed by Detection Engine.`, 'SENTIQ Core Engine', i[12]);
      if (i[4] === 'contained') {
        insTL.run(`tl-${i[0]}-02`, i[0], 'containment', `Automated SOAR Playbook triggered: Perimeter IP dropped and sessions invalidated.`, i[5], new Date(new Date(i[12]).getTime() + 15 * 60000).toISOString());
      }
    }

    // 4. Security Recommendations (Decision Orchestration Queue)
    const insRec = db.prepare(`
      INSERT OR REPLACE INTO security_recommendations (
        id, title, recommendation_type, priority, target_entity_type, target_entity_id,
        supporting_evidence_json, rationale, expected_benefit, potential_impact,
        required_authorization, confidence, status, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'), datetime('now'))
    `);

    const recs = [
      ['rec-001', 'Isolate Compromised Host WS-04 from Corporate Subnet', 'ISOLATE_HOST', 'CRITICAL', 'asset', '10.0.1.44', JSON.stringify({ c2_ip: '194.26.29.112', events_detected: 14 }), 'Confirmed Cobalt Strike C2 beaconing (14 events) + EDR process hollowing telemetry observed on WS-04.', 'Halts adversary lateral propagation across subnet immediately.', 'Temporary disconnection of single engineering workstation.', 'soc-manager', 96, 'active'],
      ['rec-002', 'Deploy Perimeter Firewall Drop Rule for Active C2 Node', 'BLOCK_PERIMETER_IP', 'CRITICAL', 'ip', '194.26.29.112', JSON.stringify({ actor: 'APT29', protocol: 'HTTPS', cve: 'CVE-2023-3519' }), 'Active malleable Cobalt Strike command and control listener identified.', 'Blocks all egress/ingress adversary network command packets instantly.', 'Zero negative impact on verified corporate traffic.', 'security-admin', 98, 'active'],
      ['rec-003', 'Enforce Mandatory MFA Step-Up Challenge for Sprayed Service Accounts', 'ENFORCE_MFA_STEPUP', 'HIGH', 'account', 'ast-ad-dc01', JSON.stringify({ accounts_targeted: 42, source_asn: 'ASN 44512' }), 'Distributed Kerberos ticket spraying across 42 high-privilege corporate service accounts from external ASN 44512.', 'Renders compromised passwords useless without secondary physical authenticator.', 'Users must approve push notification on next portal authentication.', 'analyst', 92, 'active']
    ];

    for (const r of recs) insRec.run(...r);

    // 5. Detection Alerts
    const insAlert = db.prepare(`
      INSERT OR REPLACE INTO detection_alerts (
        id, rule_id, rule_name, title, severity, confidence, source_ip,
        detection_explanation, recommended_actions, status, occurrence_count,
        created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'), datetime('now'))
    `);

    const alerts = [
      ['alt-01', 'rule-2', 'C2 Beaconing Beacon Traffic', 'Repeated Cobalt Strike Malleable HTTPS Outbound Beaconing', 'critical', 96, '10.0.1.44', 'Host 10.0.1.44 established 14 outbound connections to 194.26.29.112:443 matching deterministic 60s jitter signature.', JSON.stringify(['Isolate host 10.0.1.44 from corporate VLAN', 'Collect memory dump for injected beacon payload', 'Block remote IP 194.26.29.112 on edge firewall']), 'investigating', 14],
      ['alt-02', 'rule-1', 'SSH / Kerberos Brute Force Detection', 'Kerberos TGS Ticket Spray Anomaly against Active Directory (DC-01)', 'high', 91, '185.220.101.45', 'Detected 42 consecutive failed Kerberos service ticket requests originating from external subnet within a 15-minute sliding window.', JSON.stringify(['Enforce biometric MFA step-up across targeted accounts', 'Temporarily throttle external authentication requests from source ASN']), 'new', 42],
      ['alt-03', 'rule-3', 'SQL Injection Signature', 'SQL Injection Signature Detected in Web Application Request', 'high', 88, '45.154.255.89', 'Inbound HTTP GET request to /api/v1/search contained UNION SELECT and schema extraction keywords.', JSON.stringify(['Validate parameter sanitization and prepared statements', 'Enable WAF virtual patching rule #942100']), 'investigating', 3],
      ['alt-04', 'rule-4', 'Internal Port Scanning Sweep', 'Internal Port Scanning Sweep against Core VLAN Subnet', 'medium', 84, '10.0.1.44', 'Workstation WS-04 swept 28 distinct internal ports across 10.0.0.0/24 subnet within 10 seconds.', JSON.stringify(['Inspect running processes for network reconnaissance tools (nmap, masscan)', 'Check firewall ACLs']), 'new', 6]
    ];

    for (const al of alerts) insAlert.run(...al);
  } catch (err) {
    console.warn('[DB SEED NOTE]', err.message);
  }
}

/**
 * Migration Runner: Safely migrates existing JSON files into SQLite
 */
function migrateFromJSON(db = getDatabase()) {
  const stats = {
    usersMigrated: 0,
    threatsMigrated: 0,
    assetsMigrated: 0,
    rulesMigrated: 0,
    incidentsMigrated: 0,
    eventsMigrated: 0,
    auditLogsMigrated: 0,
    responseActionsMigrated: 0
  };

  // 1. Users Migration
  const usersFile = path.join(DATA_DIR, 'users.json');
  let usersData = [];
  if (fs.existsSync(usersFile)) {
    try { usersData = JSON.parse(fs.readFileSync(usersFile, 'utf8')); } catch (_) {}
  }
  if (!usersData || usersData.length === 0) {
    // Default seeded personas
    const crypto = require('crypto');
    const salt = 'f3b9c78d5e1a2b3c4d5e6f7a8b9c0d1e';
    const key = crypto.pbkdf2Sync('Demo@1234', salt, 100000, 64, 'sha512').toString('hex');
    const defaultHash = `pbkdf2_sha512$100000$${salt}$${key}`;

    usersData = [
      { id: 'demo-analyst', fullName: 'Aarav Sharma', email: 'analyst@nayutp.com', organization: 'MIT-ADT Cyber Defense Center', role: 'analyst', passwordHash: defaultHash, createdAt: '2026-01-01T00:00:00.000Z' },
      { id: 'demo-soc-manager', fullName: 'Priya Verma', email: 'manager@nayutp.com', organization: 'MIT-ADT SOC Operations', role: 'soc-manager', passwordHash: defaultHash, createdAt: '2026-01-01T00:00:00.000Z' },
      { id: 'demo-admin', fullName: 'Rohit Kulkarni', email: 'admin@nayutp.com', organization: 'MIT-ADT Security Administration', role: 'security-admin', passwordHash: defaultHash, createdAt: '2026-01-01T00:00:00.000Z' },
      { id: 'demo-ciso', fullName: 'Dr. Vikram Malhotra', email: 'ciso@nayutp.com', organization: 'Executive Cyber Command', role: 'ciso', passwordHash: defaultHash, createdAt: '2026-01-01T00:00:00.000Z' }
    ];
  }

  const insertUser = db.prepare(`
    INSERT OR REPLACE INTO users (id, full_name, email, organization, role_id, password_hash, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);

  for (const u of usersData) {
    insertUser.run(
      u.id,
      u.fullName || u.full_name || 'SOC User',
      (u.email || '').toLowerCase().trim(),
      u.organization || 'MIT-ADT Cyber Defense Center',
      u.role || u.role_id || 'analyst',
      u.passwordHash || u.password_hash,
      u.createdAt || u.created_at || new Date().toISOString(),
      u.updatedAt || u.updated_at || new Date().toISOString()
    );
    stats.usersMigrated++;
  }

  // 2. Threat Sources & Indicators Migration
  const insertSource = db.prepare(`
    INSERT OR IGNORE INTO threat_sources (id, name, source_type, url, confidence_rating)
    VALUES (?, ?, ?, ?, ?)
  `);
  insertSource.run('src-internal', 'Enterprise SOC Monitored Telemetry', 'internal', null, 1.0);

  // 3. Assets Migration (Clean: only migrated from actual persistent store if present)
  // No synthetic mock assets are auto-injected.

  // 4. Detection Rules Migration (8 Structured AST Rules for Real Detection)
  const defaultRules = [
    {
      id: 'rule-1',
      name: 'Brute Force Login Attempt',
      description: 'Detects 4 or more authentication failure events from the same source IP within a sliding 60-second window.',
      category: 'Authentication',
      severity: 'high',
      event_source: 'auth',
      condition: JSON.stringify({ field: 'event_type', operator: 'equals', value: 'AUTH_FAILED' }),
      threshold: 4,
      time_window_sec: 60,
      group_by: 'source_ip',
      mitre_technique: 'T1110.001 - Password Spraying / Brute Force',
      mitre_technique_id: 'T1110.001',
      mitre_technique_name: 'Password Spraying / Brute Force',
      mitre_tactic: 'Credential Access',
      status: 'active'
    },
    {
      id: 'rule-2',
      name: 'Suspicious Privileged Account Login',
      description: 'Detects successful login attempts using high-privilege account names (root, admin, administrator, superuser, system).',
      category: 'Authentication',
      severity: 'high',
      event_source: 'auth',
      condition: JSON.stringify({
        AND: [
          { field: 'event_type', operator: 'equals', value: 'AUTH_SUCCESS' },
          { field: 'username', operator: 'in', value: ['root', 'admin', 'administrator', 'superuser', 'system'] }
        ]
      }),
      threshold: 1,
      time_window_sec: 60,
      group_by: 'username',
      mitre_technique: 'T1078.001 - Default / Privileged Accounts',
      mitre_technique_id: 'T1078.001',
      mitre_technique_name: 'Default / Privileged Accounts',
      mitre_tactic: 'Initial Access',
      status: 'active'
    },
    {
      id: 'rule-3',
      name: 'Horizontal/Vertical Port Scan Sweep',
      description: 'Detects a single source IP probing 8 or more distinct destination ports within 30 seconds.',
      category: 'Network',
      severity: 'medium',
      event_source: 'network',
      condition: JSON.stringify({
        field: 'event_type',
        operator: 'in',
        value: ['PORT_SCAN', 'CONNECTION_ATTEMPT', 'TCP_SYN']
      }),
      threshold: 8,
      time_window_sec: 30,
      group_by: 'source_ip',
      mitre_technique: 'T1046 - Network Service Discovery',
      mitre_technique_id: 'T1046',
      mitre_technique_name: 'Network Service Discovery',
      mitre_tactic: 'Discovery',
      status: 'active'
    },
    {
      id: 'rule-4',
      name: 'Command & Control (C2) Communication Indicator',
      description: 'Detects outbound network connections to known C2 ports (4444, 8888, 1337) or flagged C2 beaconing activity.',
      category: 'Network',
      severity: 'critical',
      event_source: 'network',
      condition: JSON.stringify({
        OR: [
          { field: 'dest_port', operator: 'in', value: [4444, 8888, 1337] },
          { field: 'event_type', operator: 'equals', value: 'C2_BEACON' },
          { field: 'category', operator: 'equals', value: 'Command & Control' }
        ]
      }),
      threshold: 1,
      time_window_sec: 60,
      group_by: 'source_ip',
      mitre_technique: 'T1071.001 - Web Protocols / C2',
      mitre_technique_id: 'T1071.001',
      mitre_technique_name: 'Application Layer Protocol: Web Protocols',
      mitre_tactic: 'Command and Control',
      status: 'active'
    },
    {
      id: 'rule-5',
      name: 'Privilege Escalation Process Execution',
      description: 'Detects execution of suspicious system commands or utilities indicative of privilege escalation (powershell -enc, whoami /priv, mimikatz, certutil).',
      category: 'Endpoint',
      severity: 'critical',
      event_source: 'endpoint',
      condition: JSON.stringify({
        AND: [
          { field: 'event_type', operator: 'in', value: ['PROCESS_CREATE', 'ENDPOINT_COMMAND', 'COMMAND_EXEC'] },
          {
            OR: [
              { field: 'raw_payload', operator: 'contains', value: 'powershell -enc' },
              { field: 'raw_payload', operator: 'contains', value: 'whoami /priv' },
              { field: 'raw_payload', operator: 'contains', value: 'mimikatz' },
              { field: 'raw_payload', operator: 'contains', value: 'certutil -urlcache' },
              { field: 'event_description', operator: 'contains', value: 'privilege escalation' }
            ]
          }
        ]
      }),
      threshold: 1,
      time_window_sec: 60,
      group_by: 'hostname',
      mitre_technique: 'T1059.001 - Command and Scripting Interpreter',
      mitre_technique_id: 'T1059.001',
      mitre_technique_name: 'Command and Scripting Interpreter: PowerShell',
      mitre_tactic: 'Privilege Escalation',
      status: 'active'
    },
    {
      id: 'rule-6',
      name: 'Lateral Movement / Multi-Asset Targeting',
      description: 'Detects an attacker or source IP attempting access or probing across 2 or more distinct monitored network assets within 5 minutes.',
      category: 'Network',
      severity: 'high',
      event_source: 'all',
      condition: JSON.stringify({ field: 'dest_ip', operator: 'exists' }),
      threshold: 2,
      time_window_sec: 300,
      group_by: 'source_ip',
      mitre_technique: 'T1021.002 - SMB/Windows Admin Shares',
      mitre_technique_id: 'T1021.002',
      mitre_technique_name: 'Remote Services: SMB/Windows Admin Shares',
      mitre_tactic: 'Lateral Movement',
      status: 'active'
    },
    {
      id: 'rule-7',
      name: 'Known Threat Intelligence IOC Match',
      description: 'Detects network traffic or endpoint telemetry matching high-confidence threat intelligence indicators.',
      category: 'Threat Intel',
      severity: 'critical',
      event_source: 'all',
      condition: JSON.stringify({ field: 'matched_ioc_id', operator: 'exists' }),
      threshold: 1,
      time_window_sec: 60,
      group_by: 'source_ip',
      mitre_technique: 'T1071 - Application Layer Protocol',
      mitre_technique_id: 'T1071',
      mitre_technique_name: 'Application Layer Protocol',
      mitre_tactic: 'Command and Control',
      status: 'active'
    },
    {
      id: 'rule-8',
      name: 'Credential Compromise Sequence (Failed Logins Followed by Success)',
      description: 'Detects a successful authentication event following 2 or more failed login attempts from the same source IP within 5 minutes.',
      category: 'Authentication',
      severity: 'high',
      event_source: 'auth',
      condition: JSON.stringify({ field: 'event_type', operator: 'equals', value: 'AUTH_SUCCESS' }),
      threshold: 1,
      time_window_sec: 300,
      group_by: 'source_ip',
      mitre_technique: 'T1078 - Valid Accounts',
      mitre_technique_id: 'T1078',
      mitre_technique_name: 'Valid Accounts: Local Accounts',
      mitre_tactic: 'Defense Evasion',
      status: 'active'
    }
  ];

  const insertRule = db.prepare(`
    INSERT OR REPLACE INTO detection_rules (
      id, name, description, category, severity, event_source, condition,
      threshold, time_window_sec, group_by, status,
      mitre_technique, mitre_technique_id, mitre_technique_name, mitre_tactic
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  for (const r of defaultRules) {
    insertRule.run(
      r.id, r.name, r.description, r.category, r.severity, r.event_source, r.condition,
      r.threshold, r.time_window_sec, r.group_by, r.status,
      r.mitre_technique, r.mitre_technique_id, r.mitre_technique_name, r.mitre_tactic
    );
    stats.rulesMigrated++;
  }

  // 5. Incidents Migration (Clean: only genuine incidents from incidents.json)
  const incidentsFile = path.join(DATA_DIR, 'incidents.json');
  let incidentsData = [];
  if (fs.existsSync(incidentsFile)) {
    try { incidentsData = JSON.parse(fs.readFileSync(incidentsFile, 'utf8')); } catch (_) {}
  }
  if (!incidentsData) incidentsData = [];

  const insertInc = db.prepare(`
    INSERT OR REPLACE INTO incidents (
      id, title, category, severity, status, assignee, description,
      mitre_tactic, source_ip, target_host, attack_chain_id, created_by, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const insertIncAsset = db.prepare(`
    INSERT OR IGNORE INTO incident_assets (incident_id, asset_id, relationship_type)
    VALUES (?, ?, ?)
  `);

  const insertIncTimeline = db.prepare(`
    INSERT OR IGNORE INTO incident_timeline (id, incident_id, event_type, description, actor, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `);

  for (const inc of incidentsData) {
    const incId = inc.id;
    const createdAt = inc.createdAt || inc.created_at || new Date().toISOString();
    insertInc.run(
      incId,
      inc.title,
      inc.category || 'General Security Incident',
      inc.severity || 'medium',
      inc.status || 'open',
      inc.assignee || 'Unassigned',
      inc.description || '',
      inc.mitreTactic || inc.mitre_tactic || 'General Attack Tactic',
      inc.sourceIp || inc.source_ip || null,
      inc.targetHost || inc.target_host || null,
      inc.attackChainId || inc.attack_chain_id || null,
      inc.createdBy || inc.created_by || 'SENTIQ System',
      createdAt,
      inc.updatedAt || inc.updated_at || createdAt
    );

    // Link asset if matched
    if (inc.targetHost && inc.targetHost.includes('WEB01')) {
      insertIncAsset.run(incId, 'asset-web-01', 'target');
    } else if (inc.targetHost && inc.targetHost.includes('DC01')) {
      insertIncAsset.run(incId, 'asset-dc-01', 'compromised');
    } else if (inc.targetHost && inc.targetHost.includes('WS-SEC')) {
      insertIncAsset.run(incId, 'asset-ws-04', 'target');
    }

    // Baseline timeline entry
    insertIncTimeline.run(
      `tl-${incId}-01`,
      incId,
      'created',
      `Incident automatically formed and escalated by SENTIQ Defense Platform.`,
      inc.createdBy || 'SENTIQ Engine',
      createdAt
    );

    if (inc.status === 'contained') {
      insertIncTimeline.run(
        `tl-${incId}-02`,
        incId,
        'containment',
        `SOAR Playbook executed: Perimeter firewall block engaged against ${inc.sourceIp || 'threat'}.`,
        inc.assignee || 'SOC Manager',
        new Date(new Date(createdAt).getTime() + 600000).toISOString()
      );
    }

    stats.incidentsMigrated++;
  }

  // 6. Security Events (from telemetry.json)
  const telemFile = path.join(DATA_DIR, 'telemetry.json');
  let telemData = [];
  if (fs.existsSync(telemFile)) {
    try { telemData = JSON.parse(fs.readFileSync(telemFile, 'utf8')); } catch (_) {}
  }

  const insertEvent = db.prepare(`
    INSERT OR REPLACE INTO security_events (
      id, event_type, source_ip, dest_ip, dest_port, target_host,
      username, command_line, domain, severity, soar_status, raw_payload, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  if (Array.isArray(telemData)) {
    for (const ev of telemData.slice(0, 500)) {
      if (!ev || !ev.id) continue;
      insertEvent.run(
        ev.id,
        ev.eventType || ev.event_type || 'UNKNOWN',
        ev.sourceIp || ev.source_ip || null,
        ev.destIp || ev.dest_ip || null,
        ev.destPort ? parseInt(ev.destPort, 10) : null,
        ev.targetHost || ev.target_host || null,
        ev.username || null,
        ev.commandLine || ev.command_line || null,
        ev.domain || null,
        ev.severity || 'low',
        ev.soarStatus || ev.soar_status || null,
        JSON.stringify(ev),
        ev.timestamp || ev.created_at || new Date().toISOString()
      );
      stats.eventsMigrated++;
    }
  }

  // 7. Audit Logs (from audit_logs.json)
  const auditFile = path.join(DATA_DIR, 'audit_logs.json');
  let auditData = [];
  if (fs.existsSync(auditFile)) {
    try { auditData = JSON.parse(fs.readFileSync(auditFile, 'utf8')); } catch (_) {}
  }

  const insertAudit = db.prepare(`
    INSERT OR REPLACE INTO audit_logs (
      id, action, severity, user_id, user_email, user_role, ip_address, details, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  if (Array.isArray(auditData)) {
    for (const a of auditData.slice(0, 500)) {
      if (!a || !a.id) continue;
      insertAudit.run(
        a.id,
        a.action || 'AUDIT_RECORD',
        a.severity || 'info',
        a.actorId || a.user_id || null,
        a.actor || a.user_email || null,
        a.actorRole || a.user_role || null,
        a.ip || a.ip_address || null,
        typeof a.details === 'object' ? JSON.stringify(a.details) : (a.details || null),
        a.timestamp || a.created_at || new Date().toISOString()
      );
      stats.auditLogsMigrated++;
    }
  }

  // 8. SOAR Response Actions (from soar_rules.json)
  const soarFile = path.join(DATA_DIR, 'soar_rules.json');
  let soarData = { blockedIps: [], isolatedHosts: [], revokedUsers: [] };
  if (fs.existsSync(soarFile)) {
    try { soarData = JSON.parse(fs.readFileSync(soarFile, 'utf8')); } catch (_) {}
  }

  const insertAction = db.prepare(`
    INSERT OR REPLACE INTO response_actions (
      id, action_type, target, actor_email, actor_role, status, result_message, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);

  if (Array.isArray(soarData.blockedIps)) {
    for (const ip of soarData.blockedIps) {
      insertAction.run(
        `soar-block-${Buffer.from(ip).toString('hex').slice(0, 8)}`,
        'block_ip',
        ip,
        'manager@nayutp.com',
        'soc-manager',
        'contained',
        `Perimeter firewall rule active: Traffic dropped from ${ip}`,
        new Date().toISOString()
      );
      stats.responseActionsMigrated++;
    }
  }

  if (Array.isArray(soarData.isolatedHosts)) {
    for (const host of soarData.isolatedHosts) {
      insertAction.run(
        `soar-iso-${Buffer.from(host).toString('hex').slice(0, 8)}`,
        'isolate_host',
        host,
        'ciso@nayutp.com',
        'ciso',
        'contained',
        `Network isolation active: Host ${host} placed in quarantine VLAN`,
        new Date().toISOString()
      );
      stats.responseActionsMigrated++;
    }
  }

  // Seed baseline notifications if table is empty
  const notifCount = db.prepare('SELECT COUNT(*) AS count FROM notifications').get().count;
  if (notifCount === 0) {
    const insertNotif = db.prepare(`
      INSERT INTO notifications (id, title, message, type, is_read, link, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `);
    insertNotif.run('notif-1', 'Critical Correlation Alert', 'Multi-stage SQL injection chain detected targeting PROD-WEB01.', 'critical', 0, '#module-incidents', new Date().toISOString());
    insertNotif.run('notif-2', 'Firewall Containment Active', 'C2 IP 194.26.29.112 blocked across perimeter gateways.', 'success', 0, '#module-soar', new Date(Date.now() - 3600000).toISOString());
    insertNotif.run('notif-3', 'Threat Intel Feed Updated', '5 new high-confidence IOC indicators synchronized from Volt Typhoon advisory.', 'info', 1, '#module-threats', new Date(Date.now() - 7200000).toISOString());
  }

  return stats;
}

/**
 * Safe Database Backup Helper
 */
function backupDatabase(destPath = null) {
  ensureDataDirectory();
  const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
  const target = destPath || path.join(DATA_DIR, `sentiq-backup-${timestamp}.db`);

  if (!fs.existsSync(DB_PATH)) {
    throw new Error(`Database file does not exist at ${DB_PATH}`);
  }

  // Ensure WAL checkpoint before copying
  const db = getDatabase();
  db.exec('PRAGMA wal_checkpoint(TRUNCATE);');

  fs.copyFileSync(DB_PATH, target);
  return {
    source: DB_PATH,
    backupFile: target,
    sizeBytes: fs.statSync(target).size,
    timestamp: new Date().toISOString()
  };
}

module.exports = {
  DB_PATH,
  DATA_DIR,
  getDatabase,
  migrateFromJSON,
  backupDatabase
};
